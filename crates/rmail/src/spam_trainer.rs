//! Bounded external spam trainer (sa-learn / Rspamd) behind
//! [`SpamTrainer`](crate::spam_report::SpamTrainer).
//!
//! The command is never invoked through a shell. The caller supplies an
//! absolute program path, separate spam/ham argument vectors and bounds; the
//! message is written to stdin by a helper thread while the parent enforces a
//! timeout and kills the process on expiry. stdout/stderr are discarded so a
//! chatty trainer cannot grow memory.
//!
//! `CommandRunner` is the injected seam: tests use a fake, production uses
//! [`ProcessRunner`]. The trainer reports only success/failure through the
//! existing [`TrainFailure`] contract; the reporter owns counters.

use std::fmt;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::spam_report::{ReportKind, SpamTrainer, TrainFailure};

pub const MAX_PROGRAM_BYTES: usize = 512;
pub const MAX_ARGS: usize = 32;
pub const MAX_ARG_BYTES: usize = 1024;
pub const MAX_MESSAGE_BYTES: usize = 50 * 1024 * 1024;
pub const MIN_TIMEOUT: Duration = Duration::from_millis(100);
pub const MAX_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrainerSpec {
    /// Absolute path to the trainer binary (no PATH lookup).
    pub program: String,
    pub spam_args: Vec<String>,
    pub ham_args: Vec<String>,
    pub timeout: Duration,
    pub max_message_bytes: usize,
}

impl TrainerSpec {
    pub fn validate(&self) -> Result<(), TrainerSpecError> {
        if self.program.is_empty()
            || self.program.len() > MAX_PROGRAM_BYTES
            || !Path::new(&self.program).is_absolute()
            || self.program.chars().any(char::is_control)
        {
            return Err(TrainerSpecError::InvalidProgram);
        }
        for args in [&self.spam_args, &self.ham_args] {
            if args.len() > MAX_ARGS {
                return Err(TrainerSpecError::InvalidArgs);
            }
            for argument in args {
                if argument.len() > MAX_ARG_BYTES
                    || argument
                        .chars()
                        .any(|character| character.is_control() && character != '\t')
                {
                    return Err(TrainerSpecError::InvalidArgs);
                }
            }
        }
        if self.timeout < MIN_TIMEOUT || self.timeout > MAX_TIMEOUT {
            return Err(TrainerSpecError::InvalidTimeout);
        }
        if !(1..=MAX_MESSAGE_BYTES).contains(&self.max_message_bytes) {
            return Err(TrainerSpecError::InvalidMessageLimit);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrainerSpecError {
    InvalidProgram,
    InvalidArgs,
    InvalidTimeout,
    InvalidMessageLimit,
}

impl fmt::Display for TrainerSpecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidProgram => "invalid trainer program",
            Self::InvalidArgs => "invalid trainer arguments",
            Self::InvalidTimeout => "invalid trainer timeout",
            Self::InvalidMessageLimit => "invalid trainer message limit",
        })
    }
}

impl std::error::Error for TrainerSpecError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunnerError {
    Spawn,
    Write,
    Wait,
    Exit,
    Timeout,
}

/// Executes one bounded trainer process.
pub trait CommandRunner {
    fn run(
        &mut self,
        program: &str,
        args: &[String],
        stdin: &[u8],
        timeout: Duration,
    ) -> Result<(), RunnerError>;
}

/// Real process runner: no shell, bounded timeout, discarded output.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcessRunner;

impl CommandRunner for ProcessRunner {
    fn run(
        &mut self,
        program: &str,
        args: &[String],
        stdin_data: &[u8],
        timeout: Duration,
    ) -> Result<(), RunnerError> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| RunnerError::Spawn)?;
        let mut stdin = child.stdin.take().ok_or(RunnerError::Spawn)?;
        let bytes = stdin_data.to_vec();
        let writer = std::thread::spawn(move || {
            let _ = stdin.write_all(&bytes);
            let _ = stdin.flush();
        });
        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let _ = writer.join();
                    return if status.success() {
                        Ok(())
                    } else {
                        Err(RunnerError::Exit)
                    };
                }
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = writer.join();
                    return Err(RunnerError::Timeout);
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = writer.join();
                    return Err(RunnerError::Wait);
                }
            }
        }
    }
}

/// `SpamTrainer` adapter around one command specification and runner.
pub struct CommandTrainer<R> {
    spec: TrainerSpec,
    runner: R,
}

impl<R> CommandTrainer<R> {
    pub fn new(spec: TrainerSpec, runner: R) -> Result<Self, TrainerSpecError> {
        spec.validate()?;
        Ok(Self { spec, runner })
    }

    pub fn spec(&self) -> &TrainerSpec {
        &self.spec
    }

    pub fn runner_mut(&mut self) -> &mut R {
        &mut self.runner
    }

    /// Replace the spec after revalidation (operator settings change).
    pub fn set_spec(&mut self, spec: TrainerSpec) -> Result<(), TrainerSpecError> {
        spec.validate()?;
        self.spec = spec;
        Ok(())
    }
}

impl<R: CommandRunner> SpamTrainer for CommandTrainer<R> {
    fn train(&mut self, kind: ReportKind, message: &[u8]) -> Result<(), TrainFailure> {
        if message.is_empty() || message.len() > self.spec.max_message_bytes {
            return Err(TrainFailure);
        }
        let args = match kind {
            ReportKind::Spam => &self.spec.spam_args,
            ReportKind::Ham => &self.spec.ham_args,
        };
        self.runner
            .run(&self.spec.program, args, message, self.spec.timeout)
            .map_err(|_| TrainFailure)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeRunner {
        calls: Vec<(String, Vec<String>, Vec<u8>)>,
        result: Result<(), RunnerError>,
    }

    impl FakeRunner {
        fn ok() -> Self {
            Self {
                calls: Vec::new(),
                result: Ok(()),
            }
        }

        fn failing(error: RunnerError) -> Self {
            Self {
                calls: Vec::new(),
                result: Err(error),
            }
        }
    }

    impl CommandRunner for FakeRunner {
        fn run(
            &mut self,
            program: &str,
            args: &[String],
            stdin: &[u8],
            _timeout: Duration,
        ) -> Result<(), RunnerError> {
            self.calls
                .push((program.to_owned(), args.to_vec(), stdin.to_vec()));
            self.result
        }
    }

    fn spec() -> TrainerSpec {
        TrainerSpec {
            program: "/usr/bin/sa-learn".into(),
            spam_args: vec!["--spam".into()],
            ham_args: vec!["--ham".into()],
            timeout: Duration::from_secs(5),
            max_message_bytes: 1024,
        }
    }

    #[test]
    fn spec_validation_is_strict() {
        let mut bad = spec();
        bad.program = "sa-learn".into();
        assert_eq!(bad.validate(), Err(TrainerSpecError::InvalidProgram));
        bad.program = "/usr/bin/sa learn".into();
        assert!(bad.validate().is_ok());
        bad.program = "/usr/bin/sa\nlearn".into();
        assert_eq!(bad.validate(), Err(TrainerSpecError::InvalidProgram));

        let mut bad = spec();
        bad.spam_args = (0..=MAX_ARGS).map(|_| "x".into()).collect();
        assert_eq!(bad.validate(), Err(TrainerSpecError::InvalidArgs));
        bad.spam_args = vec!["bad\narg".into()];
        assert_eq!(bad.validate(), Err(TrainerSpecError::InvalidArgs));

        let mut bad = spec();
        bad.timeout = Duration::ZERO;
        assert_eq!(bad.validate(), Err(TrainerSpecError::InvalidTimeout));
        bad.timeout = MAX_TIMEOUT + Duration::from_secs(1);
        assert_eq!(bad.validate(), Err(TrainerSpecError::InvalidTimeout));
        bad.timeout = MIN_TIMEOUT;
        assert!(bad.validate().is_ok());

        let mut bad = spec();
        bad.max_message_bytes = 0;
        assert_eq!(bad.validate(), Err(TrainerSpecError::InvalidMessageLimit));
        bad.max_message_bytes = MAX_MESSAGE_BYTES + 1;
        assert_eq!(bad.validate(), Err(TrainerSpecError::InvalidMessageLimit));
    }

    #[test]
    fn spam_and_ham_use_their_arguments_and_forward_the_message() {
        let mut trainer = CommandTrainer::new(spec(), FakeRunner::ok()).unwrap();
        trainer
            .train(ReportKind::Spam, b"Subject: x\r\n\r\nspam\r\n")
            .unwrap();
        trainer
            .train(ReportKind::Ham, b"Subject: y\r\n\r\nham\r\n")
            .unwrap();
        let calls = &trainer.runner_mut().calls;
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, "/usr/bin/sa-learn");
        assert_eq!(calls[0].1, vec!["--spam"]);
        assert_eq!(calls[0].2, b"Subject: x\r\n\r\nspam\r\n");
        assert_eq!(calls[1].1, vec!["--ham"]);
        assert_eq!(calls[1].2, b"Subject: y\r\n\r\nham\r\n");
    }

    #[test]
    fn bounds_and_runner_failures_are_reported_without_extra_calls() {
        let mut trainer = CommandTrainer::new(spec(), FakeRunner::ok()).unwrap();
        assert!(trainer.train(ReportKind::Spam, b"").is_err());
        assert!(trainer.train(ReportKind::Spam, &[b'x'; 1025]).is_err());
        assert!(trainer.runner_mut().calls.is_empty());

        for error in [
            RunnerError::Spawn,
            RunnerError::Write,
            RunnerError::Wait,
            RunnerError::Exit,
            RunnerError::Timeout,
        ] {
            let mut trainer = CommandTrainer::new(spec(), FakeRunner::failing(error)).unwrap();
            assert!(trainer.train(ReportKind::Spam, b"x").is_err(), "{error:?}");
        }
    }

    #[test]
    fn set_spec_revalidates() {
        let mut trainer = CommandTrainer::new(spec(), FakeRunner::ok()).unwrap();
        let mut bad = spec();
        bad.timeout = Duration::ZERO;
        assert_eq!(trainer.set_spec(bad), Err(TrainerSpecError::InvalidTimeout));
        assert_eq!(trainer.spec().timeout, Duration::from_secs(5));
        let mut changed = spec();
        changed.program = "/usr/bin/rspamc".into();
        trainer.set_spec(changed).unwrap();
        assert_eq!(trainer.spec().program, "/usr/bin/rspamc");
    }

    #[cfg(unix)]
    #[test]
    fn process_runner_writes_stdin_and_classifies_exit_status() {
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("trained.eml");
        let script = format!("cat > {}", output.display());
        let mut runner = ProcessRunner;
        runner
            .run(
                "/bin/sh",
                &["-c".into(), script],
                b"Subject: x\r\n\r\nbody\r\n",
                Duration::from_secs(5),
            )
            .unwrap();
        assert_eq!(
            std::fs::read(&output).unwrap(),
            b"Subject: x\r\n\r\nbody\r\n"
        );

        assert_eq!(
            runner.run(
                "/bin/sh",
                &["-c".into(), "exit 7".into()],
                b"x",
                Duration::from_secs(5)
            ),
            Err(RunnerError::Exit)
        );
        assert_eq!(
            runner.run("/nonexistent/trainer", &[], b"x", Duration::from_secs(5)),
            Err(RunnerError::Spawn)
        );
    }

    #[cfg(unix)]
    #[test]
    fn process_runner_times_out_and_kills_the_child() {
        let mut runner = ProcessRunner;
        let started = Instant::now();
        assert_eq!(
            runner.run(
                "/bin/sh",
                &["-c".into(), "exec sleep 5".into()],
                b"x",
                Duration::from_millis(100)
            ),
            Err(RunnerError::Timeout)
        );
        assert!(started.elapsed() < Duration::from_secs(3));
    }
}

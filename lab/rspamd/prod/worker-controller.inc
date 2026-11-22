# Production controller (compose.example.yaml mounts this over the lab file).
# Learning and stats need the password; rmail sends it (RSPAMD_PASSWORD).
# The hash comes from RSPAMD_CONTROLLER_PASSWORD_HASH (rspamd exposes
# RSPAMD_* variables to config templates without the prefix); generate it
# with: docker run --rm rspamd/rspamd:3.13 rspamadm pw -p '<RSPAMD_PASSWORD>'
bind_socket = "*:11334";
password = "{= env.CONTROLLER_PASSWORD_HASH =}";
enable_password = "{= env.CONTROLLER_PASSWORD_HASH =}";
# Password-free access only from inside the rspamd container.
secure_ip = "127.0.0.1";
secure_ip = "::1";

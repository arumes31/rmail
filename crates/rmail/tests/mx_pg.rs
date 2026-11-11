//! Fresh-PostgreSQL contract for the MX recipient directory (`rmail_app`).
//!
//! Runs only with the isolated lab roles `RMAIL_TEST_MIGRATOR_URL` and
//! `RMAIL_TEST_APP_URL`.

use std::sync::Arc;
use std::time::Duration;

use rmail::mx::{PgDirectory, RecipientDirectory, Route};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, PgConnection};

async fn exec(db: &mut PgConnection, sql: &'static str) {
    sqlx::query(sql)
        .execute(&mut *db)
        .await
        .unwrap_or_else(|error| panic!("{error}: {sql}"));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires fresh isolated PostgreSQL and app role env"]
async fn mx_directory_postgres_contract() {
    let migrator = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("migrator URL");
    rmail::migration::run(&migrator).await.expect("migrations");
    let mut owner = PgConnection::connect(&migrator).await.expect("owner");
    exec(
        &mut owner,
        "INSERT INTO rmail.identity_imports
            (source_key,codec_version,descriptor,fingerprint,table_count,row_count)
         VALUES('mx-contract',1,decode('00','hex'),decode(repeat('00',32),'hex'),2,9)",
    )
    .await;
    exec(
        &mut owner,
        "INSERT INTO rmail.identity_import_rows(import_id,table_ordinal,ordinal,payload)
         SELECT i.id,t,n,decode('00','hex')
            FROM rmail.identity_imports i, generate_series(0,1) t, generate_series(0,10) n
            WHERE i.source_key='mx-contract'",
    )
    .await;
    exec(
        &mut owner,
        "INSERT INTO rmail.identity_generations
            (import_id,mapping,projection_version,domain_count,user_count,status)
         SELECT id,decode('00','hex'),1,4,4,'active'
            FROM rmail.identity_imports WHERE source_key='mx-contract'",
    )
    .await;
    exec(
        &mut owner,
        "INSERT INTO rmail.identity_domains
            (generation_id,import_id,source_table_ordinal,source_row_ordinal,name,
             disabled,domain_bin,domain_bin_address,forward,forward_domain)
         SELECT g.id,g.import_id,0,n,name,disabled,bin,bin_address,fwd,fwd_domain
            FROM rmail.identity_generations g
            JOIN rmail.identity_imports i ON i.id=g.import_id AND i.source_key='mx-contract'
            CROSS JOIN (VALUES
                (0,'example.test',false,false,NULL,false,NULL),
                (1,'bin.test',NULL::boolean,true,'catch@example.test',NULL::boolean,NULL),
                (2,'old.test',false,false,NULL,true,'new.example'),
                (3,'off.test',true,false,NULL,false,NULL)
            ) d(n,name,disabled,bin,bin_address,fwd,fwd_domain)",
    )
    .await;
    exec(
        &mut owner,
        "INSERT INTO rmail.identity_users
            (generation_id,import_id,source_table_ordinal,source_row_ordinal,address,
             username,password,home,uid,domain_name,disabled,redirect_only,
             redirect_to_legacy,discard)
         SELECT g.id,g.import_id,1,n,address,split_part(address,'@',1),'x','/synthetic',
                10001,'example.test',disabled,redirect_only,redirect,discard
            FROM rmail.identity_generations g
            JOIN rmail.identity_imports i ON i.id=g.import_id AND i.source_key='mx-contract'
            CROSS JOIN (VALUES
                (0,'alice@example.test',false,false,'copy@remote.example',false),
                (1,'redir@example.test',NULL::boolean,true,'a@remote.example,b@remote.example',NULL::boolean),
                (2,'gone@example.test',true,false,NULL,false),
                (3,'void@example.test',false,false,NULL,true)
            ) u(n,address,disabled,redirect_only,redirect,discard)",
    )
    .await;
    exec(
        &mut owner,
        "UPDATE rmail.identity_activation SET generation_id=(SELECT g.id
            FROM rmail.identity_generations g JOIN rmail.identity_imports i
            ON i.id=g.import_id WHERE i.source_key='mx-contract')",
    )
    .await;

    let app_url = std::env::var("RMAIL_TEST_APP_URL").expect("app URL");
    let app = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&app_url)
        .await
        .expect("app pool");
    let directory = Arc::new(PgDirectory::new(app));
    let route = |address: &'static str| {
        let directory = directory.clone();
        async move {
            tokio::task::spawn_blocking(move || directory.route(address))
                .await
                .unwrap()
                .expect("directory answers")
        }
    };
    let rejected = |route: Route| match route {
        Route::Rejected(failure) => failure.status,
        other => panic!("expected rejection, got {other:?}"),
    };

    assert_eq!(
        route("Alice@Example.TEST").await,
        Route::Deliver(vec![
            "alice@example.test".into(),
            "copy@remote.example".into()
        ])
    );
    assert_eq!(
        route("redir@example.test").await,
        Route::Deliver(vec!["a@remote.example".into(), "b@remote.example".into()])
    );
    assert_eq!(route("void@example.test").await, Route::Discard);
    assert_eq!(rejected(route("gone@example.test").await), "5.2.1");
    assert_eq!(rejected(route("nobody@example.test").await), "5.1.1");
    assert_eq!(
        route("anyone@bin.test").await,
        Route::Deliver(vec!["catch@example.test".into()])
    );
    assert_eq!(
        route("who@old.test").await,
        Route::Deliver(vec!["who@new.example".into()])
    );
    assert_eq!(rejected(route("x@off.test").await), "5.1.2");
    assert_eq!(rejected(route("x@elsewhere.example").await), "5.7.1");

    let local = |domain: &'static str| {
        let directory = directory.clone();
        async move {
            tokio::task::spawn_blocking(move || directory.is_local_domain(domain))
                .await
                .unwrap()
                .unwrap()
        }
    };
    assert!(local("EXAMPLE.test").await);
    assert!(!local("off.test").await);
    assert!(!local("remote.example").await);
}

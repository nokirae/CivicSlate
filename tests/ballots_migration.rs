use chrono::{Duration, Utc};
use sqlx::{PgPool, Postgres};
use uuid::Uuid;

#[ignore = "requires running PostgreSQL (DATABASE_URL)"]
#[sqlx::test(migrations = "./migrations")]
async fn ballots_append_only_revote_and_deadline(pool: PgPool) {
    let proposal_id = Uuid::new_v4();
    let now = Utc::now();

    sqlx::query(
        "INSERT INTO proposals (id, title, summary_short, status, allow_revote, voting_start_at, voting_end_at)
    VALUES ($1, 'Demo Proposal', 'Line 1\nLine 2\nLine 3', 'VOTING', TRUE, $2, $3)",
    )
    .bind(proposal_id)
    .bind(now - Duration::hours(1))
    .bind(now + Duration::minutes(30))
    .execute(&pool)
    .await
    .unwrap();

    // seq 1 -> seq 2 inside the voting window; seq 3 after voting_end_at.
    for (seq, choice, receipt, ts) in [
        (1, "YES", "r-1", now - Duration::minutes(20)),
        (2, "NO", "r-2", now - Duration::minutes(5)),
        (3, "ABSTAIN", "r-3", now + Duration::hours(2)),
    ] {
        sqlx::query(
            "INSERT INTO ballots (proposal_id, nullifier, sequence_num, choice, amount_minor_units, receipt_hash, submitted_at)
        VALUES ($1, 'n-1', $2, $3, 0, $4, $5)",
        )
        .bind(proposal_id)
        .bind(seq)
        .bind(choice)
        .bind(receipt)
        .bind(ts)
        .execute(&pool)
        .await
        .unwrap();
    }

    // 1. effective_ballots must select seq 2 ('NO') and ignore seq 3 after the deadline.
    let (eff_seq, eff_choice): (i32, String) = sqlx::query_as(
        "SELECT sequence_num, choice FROM effective_ballots WHERE proposal_id = $1 AND nullifier = 'n-1'",
    )
    .bind(proposal_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    assert_eq!(eff_seq, 2);
    assert_eq!(eff_choice, "NO");

    // 2. Duplicate (proposal_id, nullifier, sequence_num) must raise 23505.
    let dup_err = sqlx::query(
        "INSERT INTO ballots (proposal_id, nullifier, sequence_num, choice, amount_minor_units, receipt_hash, submitted_at)
    VALUES ($1, 'n-1', 2, 'YES', 0, 'r-dup', $2)",
    )
    .bind(proposal_id)
    .bind(now)
    .execute(&pool)
    .await
    .unwrap_err();

    let db_err = dup_err.as_database_error().unwrap();
    assert_eq!(db_err.code().as_deref(), Some("23505"));

    // 3. UPDATE and DELETE must fail because of trg_ballots_immutable.
    let upd_err = sqlx::query("UPDATE ballots SET choice = 'YES' WHERE receipt_hash = 'r-2'")
    .execute(&pool)
    .await
    .unwrap_err();
    assert!(upd_err.to_string().contains("append-only"));

    let del_err = sqlx::query("DELETE FROM ballots WHERE receipt_hash = 'r-1'")
    .execute(&pool)
    .await
    .unwrap_err();
    assert!(del_err.to_string().contains("append-only"));

    // Keep Postgres type import referenced.
    let _: fn() -> Postgres = || unreachable!();
}

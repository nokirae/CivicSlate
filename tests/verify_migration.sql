BEGIN;

-- 1. Test proposal with a short voting window.
INSERT INTO proposals (id, title, summary_short, status, allow_revote, voting_start_at, voting_end_at)
VALUES (
    'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
    'Test proposal',
    '1. Initial vote\n2. Revote\n3. Deadline check',
    'VOTING',
    TRUE,
    now() - interval '1 hour',
    now() + interval '1 hour'
);

-- 2. Initial ballot and revote (seq 1 -> 2).
INSERT INTO ballots (proposal_id, nullifier, sequence_num, choice, amount_minor_units, receipt_hash, submitted_at)
VALUES
    ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'null-1', 1, 'YES', 0, 'rcpt-1', now() - interval '20 minutes'),
    ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'null-1', 2, 'NO',  0, 'rcpt-2', now() - interval '10 minutes');

-- 3. Ballot after voting_end_at (stored in ballots, excluded from effective_ballots).
INSERT INTO ballots (proposal_id, nullifier, sequence_num, choice, amount_minor_units, receipt_hash, submitted_at)
VALUES
    ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'null-1', 3, 'ABSTAIN', 0, 'rcpt-3', now() + interval '2 hours');

-- Expected: choice = 'NO', sequence_num = 2.
SELECT nullifier, sequence_num, choice, receipt_hash
FROM effective_ballots
WHERE proposal_id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';

-- 4. Append-only check (expected to raise from trg_ballots_immutable).
SAVEPOINT before_update;
UPDATE ballots SET choice = 'YES' WHERE receipt_hash = 'rcpt-2';
ROLLBACK TO SAVEPOINT before_update;

SAVEPOINT before_delete;
DELETE FROM ballots WHERE receipt_hash = 'rcpt-1';
ROLLBACK TO SAVEPOINT before_delete;

ROLLBACK;

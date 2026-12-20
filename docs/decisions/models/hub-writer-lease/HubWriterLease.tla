--------------------------- MODULE HubWriterLease ---------------------------
(***************************************************************************)
(* The hub writer lease and generation-fenced writes (#748, ADR 0065).     *)
(*                                                                         *)
(* Mirrors crates/tenkai-postgres/src/postgres_imp/writer_lease.rs:        *)
(*  - Acquire: acquire_writer_lease. Locks the one lease row FOR UPDATE    *)
(*    (waits behind any FOR SHARE holder, bounded by lock_timeout), renews *)
(*    a live lease of its own at the same generation, takes a lapsed one   *)
(*    at generation + 1, and leaves the replica standby otherwise.         *)
(*  - The fence (src/writer_fence.rs): a leader role with a local deadline *)
(*    no later than the database expiry. A write starts only as leader.    *)
(*  - Check: require_writer, run after the write's statements and before   *)
(*    commit. Holder, generation and expiry must match on the database     *)
(*    clock, and the row stays locked FOR SHARE until commit.              *)
(*  - Release: release_writer_lease, which lets the lease lapse now.       *)
(*  - Abort and Crash: a statement error, idle-in-transaction timeout,     *)
(*    process death or a rolling restart. The database ends the session    *)
(*    and drops its locks; a restarted process starts as standby.          *)
(*                                                                         *)
(* Two constants switch the guards off, so the checked model shows that    *)
(* it catches a broken protocol (MutantNoCheck.cfg, MutantNoShare.cfg).    *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Replicas,       \* hub replica holders
    TTL,            \* lease lifetime, in database clock ticks
    MaxTime,        \* bound on the database clock
    MaxGen,         \* bound on the generation (release and retake grow it
                    \* without the clock moving)
    CheckAtCommit,  \* TRUE: each write runs require_writer before commit
    HoldShareLock   \* TRUE: that check holds the lease row FOR SHARE to commit

VARIABLES
    now,        \* database clock
    lease,      \* the lease row, or NoRow
    share,      \* replicas whose open write holds the row FOR SHARE
    role,       \* each replica's fence: leader at gen until deadline, or not
    tx,         \* each replica's write transaction: "idle", "open", "checked"
    txGen,      \* the generation an open write started under
    holders,    \* history: <<gen, replica>> for each lease taken at gen
    committed,  \* history: <<gen, replica>> for each committed write
    stale       \* history: <<gen, replica>> committed after gen was superseded

vars == <<now, lease, share, role, tx, txGen, holders, committed, stale>>

NoRow == [holder |-> "none", gen |-> 0, exp |-> 0]
Standby == [leader |-> FALSE, gen |-> 0, deadline |-> 0]
Gens == 0..MaxGen

TypeOK ==
    /\ now \in 0..MaxTime
    /\ lease \in [holder : Replicas \cup {"none"}, gen : Gens, exp : 0..(MaxTime + TTL)]
    /\ share \subseteq Replicas
    /\ role \in [Replicas -> [leader : BOOLEAN, gen : Gens, deadline : 0..(MaxTime + TTL)]]
    /\ tx \in [Replicas -> {"idle", "open", "checked"}]
    /\ txGen \in [Replicas -> Gens]
    /\ holders \subseteq Gens \X Replicas
    /\ committed \subseteq Gens \X Replicas
    /\ stale \subseteq Gens \X Replicas

Init ==
    /\ now = 0
    /\ lease = NoRow
    /\ share = {}
    /\ role = [r \in Replicas |-> Standby]
    /\ tx = [r \in Replicas |-> "idle"]
    /\ txGen = [r \in Replicas |-> 0]
    /\ holders = {}
    /\ committed = {}
    /\ stale = {}

Live == lease.holder # "none" /\ lease.exp > now

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<lease, share, role, tx, txGen, holders, committed, stale>>

\* A renewal blocked behind a FOR SHARE holder times out; renew() then sets
\* the fence to standby.
AcquireTimesOut(r) ==
    /\ share # {}
    /\ role' = [role EXCEPT ![r] = Standby]
    /\ UNCHANGED <<now, lease, share, tx, txGen, holders, committed, stale>>

Acquire(r) ==
    /\ share = {}
    /\ IF Live /\ lease.holder # r
       THEN /\ role' = [role EXCEPT ![r] = Standby]
            /\ UNCHANGED <<lease, holders>>
       ELSE LET g == IF Live THEN lease.gen ELSE lease.gen + 1
            IN /\ g <= MaxGen
               /\ lease' = [holder |-> r, gen |-> g, exp |-> now + TTL]
               /\ holders' = holders \cup {<<g, r>>}
               \* The local deadline counts from before the request, so it
               \* is at or before the database expiry.
               /\ \E early \in {0, 1} :
                    role' = [role EXCEPT ![r] =
                               [leader |-> TRUE, gen |-> g, deadline |-> now + TTL - early]]
    /\ UNCHANGED <<now, share, tx, txGen, committed, stale>>

\* The update waits behind FOR SHARE holders and times out; the fence is
\* standby either way.
Release(r) ==
    /\ role' = [role EXCEPT ![r] = Standby]
    /\ lease' = IF share = {} /\ lease.holder = r
                THEN [lease EXCEPT !.exp = IF lease.exp < now THEN lease.exp ELSE now]
                ELSE lease
    /\ UNCHANGED <<now, share, tx, txGen, holders, committed, stale>>

BeginWrite(r) ==
    /\ tx[r] = "idle"
    /\ role[r].leader
    /\ now < role[r].deadline
    /\ tx' = [tx EXCEPT ![r] = "open"]
    /\ txGen' = [txGen EXCEPT ![r] = role[r].gen]
    /\ UNCHANGED <<now, lease, share, role, holders, committed, stale>>

Check(r) ==
    /\ CheckAtCommit
    /\ tx[r] = "open"
    /\ IF lease.holder = r /\ lease.gen = txGen[r] /\ Live
       THEN /\ tx' = [tx EXCEPT ![r] = "checked"]
            /\ share' = IF HoldShareLock THEN share \cup {r} ELSE share
       ELSE /\ tx' = [tx EXCEPT ![r] = "idle"]
            /\ UNCHANGED share
    /\ UNCHANGED <<now, lease, role, txGen, holders, committed, stale>>

Commit(r) ==
    /\ \/ tx[r] = "checked"
       \/ ~CheckAtCommit /\ tx[r] = "open"
    /\ committed' = committed \cup {<<txGen[r], r>>}
    /\ stale' = IF txGen[r] < lease.gen THEN stale \cup {<<txGen[r], r>>} ELSE stale
    /\ tx' = [tx EXCEPT ![r] = "idle"]
    /\ share' = share \ {r}
    /\ UNCHANGED <<now, lease, role, txGen, holders>>

Abort(r) ==
    /\ tx[r] # "idle"
    /\ tx' = [tx EXCEPT ![r] = "idle"]
    /\ share' = share \ {r}
    /\ UNCHANGED <<now, lease, role, txGen, holders, committed, stale>>

Crash(r) ==
    /\ role' = [role EXCEPT ![r] = Standby]
    /\ tx' = [tx EXCEPT ![r] = "idle"]
    /\ share' = share \ {r}
    /\ UNCHANGED <<now, lease, txGen, holders, committed, stale>>

Next ==
    \/ Tick
    \/ \E r \in Replicas :
         \/ Acquire(r) \/ AcquireTimesOut(r) \/ Release(r)
         \/ BeginWrite(r) \/ Check(r) \/ Commit(r) \/ Abort(r) \/ Crash(r)

Spec == Init /\ [][Next]_vars

\* Replicas are interchangeable; check one ordering of each.
Symmetry == Permutations(Replicas)

-----------------------------------------------------------------------------
(* Safety.                                                                 *)

\* Each generation names one holder.
OneHolderPerGeneration ==
    \A a, b \in holders : a[1] = b[1] => a[2] = b[2]

\* Every committed write came from the replica holding its generation, so no
\* two replicas commit in one generation.
OneWriterPerGeneration == committed \subseteq holders

\* No write commits under a generation after a takeover superseded it.
NoStaleCommit == stale = {}

\* The generation never goes back.
GenerationOnlyGrows == [][lease'.gen >= lease.gen]_vars
=============================================================================

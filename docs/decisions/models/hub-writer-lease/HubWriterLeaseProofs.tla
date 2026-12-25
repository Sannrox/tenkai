------------------------ MODULE HubWriterLeaseProofs ------------------------
(***************************************************************************)
(* Proof that the hub writer lease is safe at every size (#1672).          *)
(*                                                                         *)
(* The model checker explores HubWriterLease within small bounds. Here     *)
(* Replicas is any set, and TTL, MaxTime and MaxGen are any numbers. A     *)
(* violation would happen after finitely many steps, so within some        *)
(* MaxTime and MaxGen: proving every value covers runs without a bound.    *)
(*                                                                         *)
(* `python3 scripts/ci/prove_lease.py` checks this with the TLA+ proof     *)
(* system. TLC never reads this module.                                    *)
(***************************************************************************)
EXTENDS HubWriterLease, TLAPS

ASSUME Sizes ==
    /\ "none" \notin Replicas
    /\ TTL \in Nat /\ TTL > 0
    /\ MaxTime \in Nat
    /\ MaxGen \in Nat

\* The two guards of the protocol as built.
ASSUME ChecksAtCommit == CheckAtCommit = TRUE
ASSUME HoldsTheRow == HoldShareLock = TRUE

\* What every step preserves. A checked write holds the lease row, and the
\* generation moves only while nobody holds it, so the write commits under
\* the current generation.
Inv ==
    /\ TypeOK
    /\ \A h \in holders : h[1] <= lease.gen
    /\ OneHolderPerGeneration
    /\ lease.holder # "none" => <<lease.gen, lease.holder>> \in holders
    /\ \A r \in Replicas : role[r].leader => <<role[r].gen, r>> \in holders
    /\ \A r \in Replicas : tx[r] # "idle" => <<txGen[r], r>> \in holders
    /\ \A r \in Replicas : tx[r] = "checked" => r \in share /\ txGen[r] = lease.gen
    /\ OneWriterPerGeneration
    /\ NoStaleCommit

LEMMA InitInv == Init => Inv
BY Sizes DEF Init, Inv, TypeOK, NoRow, Standby, Gens, OneHolderPerGeneration,
    OneWriterPerGeneration, NoStaleCommit

LEMMA NextInv == Inv /\ [Next]_vars => Inv'
<1> SUFFICES ASSUME Inv, [Next]_vars PROVE Inv'
  OBVIOUS
<1> USE Sizes DEF Inv, TypeOK, Gens, Standby, Live, OneHolderPerGeneration,
    OneWriterPerGeneration, NoStaleCommit
<1>1. CASE Tick
  BY <1>1 DEF Tick
<1>2. ASSUME NEW r \in Replicas, AcquireTimesOut(r) PROVE Inv'
  BY <1>2 DEF AcquireTimesOut
<1>3. ASSUME NEW r \in Replicas, Acquire(r) PROVE Inv'
  <2>1. CASE Live /\ lease.holder # r
    <3>1. /\ role' = [role EXCEPT ![r] = Standby]
          /\ UNCHANGED <<now, lease, share, tx, txGen, holders, committed, stale>>
      BY <1>3, <2>1 DEF Acquire
    <3> QED BY <3>1
  <2>2. CASE ~(Live /\ lease.holder # r)
    <3> DEFINE g == IF Live THEN lease.gen ELSE lease.gen + 1
    <3>1. PICK early \in {0, 1} :
            /\ share = {}
            /\ g <= MaxGen
            /\ lease' = [holder |-> r, gen |-> g, exp |-> now + TTL]
            /\ holders' = holders \cup {<<g, r>>}
            /\ role' = [role EXCEPT ![r] =
                          [leader |-> TRUE, gen |-> g, deadline |-> now + TTL - early]]
            /\ UNCHANGED <<now, share, tx, txGen, committed, stale>>
      BY <1>3, <2>2 DEF Acquire
    <3>2. g \in Gens /\ g >= lease.gen
      BY <3>1
    \* Renewed: r already holds this generation. Taken: nobody has held it.
    <3>3. \A h \in holders : h[1] = g => h[2] = r
      BY <2>2
    <3> HIDE DEF g
    <3>4. TypeOK'
      BY <3>1, <3>2
    <3>5. OneHolderPerGeneration'
      BY <3>1, <3>2, <3>3
    <3>6. \A h \in holders' : h[1] <= lease'.gen
      BY <3>1, <3>2
    <3> QED BY <3>1, <3>2, <3>4, <3>5, <3>6
  <2> QED BY <2>1, <2>2
<1>4. ASSUME NEW r \in Replicas, Release(r) PROVE Inv'
  BY <1>4 DEF Release
<1>5. ASSUME NEW r \in Replicas, BeginWrite(r) PROVE Inv'
  BY <1>5 DEF BeginWrite
<1>6. ASSUME NEW r \in Replicas, Check(r) PROVE Inv'
  BY <1>6, HoldsTheRow DEF Check
<1>7. ASSUME NEW r \in Replicas, Commit(r) PROVE Inv'
  BY <1>7, ChecksAtCommit DEF Commit
<1>8. ASSUME NEW r \in Replicas, Abort(r) PROVE Inv'
  BY <1>8 DEF Abort
<1>9. ASSUME NEW r \in Replicas, Crash(r) PROVE Inv'
  BY <1>9 DEF Crash
<1>10. CASE UNCHANGED vars
  BY <1>10 DEF vars
<1> QED
  BY <1>1, <1>2, <1>3, <1>4, <1>5, <1>6, <1>7, <1>8, <1>9, <1>10 DEF Next

THEOREM Safety ==
    Spec => [](TypeOK /\ OneHolderPerGeneration /\ OneWriterPerGeneration /\ NoStaleCommit)
<1>1. Inv => TypeOK /\ OneHolderPerGeneration /\ OneWriterPerGeneration /\ NoStaleCommit
  BY DEF Inv
<1> QED BY InitInv, NextInv, <1>1, PTL DEF Spec

THEOREM Growth == Spec => GenerationOnlyGrows
<1>1. Inv /\ [Next]_vars => [lease'.gen >= lease.gen]_vars
  BY Sizes DEF Inv, TypeOK, Gens, Live, vars, Next, Tick, Acquire, AcquireTimesOut,
    Release, BeginWrite, Check, Commit, Abort, Crash
<1> QED BY InitInv, NextInv, <1>1, PTL DEF Spec, GenerationOnlyGrows
=============================================================================

----------------------------- MODULE WaveRecord -----------------------------
(***************************************************************************)
(* One durable wave driven by several controllers (#283, #834, ADR 0069).  *)
(*                                                                         *)
(* Mirrors advance_locked, resume_existing_plan, rollback_locked and       *)
(* stop_wave in src/wave/execution.rs:                                     *)
(*  - A command claims the wave lease and loads the record. It works on    *)
(*    that copy and saves it only under the lease.                         *)
(*  - advance runs one environment; its caller repeats it.                 *)
(*  - rollback runs one rollback plan for each target, last one first.     *)
(*  - Start, Mutate and End are one plan execution. The lease renewal      *)
(*    before a mutation covers the wave lease and the environment lease.   *)
(*  - Recover: the reconciler fails a plan whose controller is gone.       *)
(*                                                                         *)
(* There is no clock: a lease may lapse and a process may crash or stall   *)
(* at any step. The wave stops on failure. Blocked reads as failed. A      *)
(* failed deployment restores the old version, as an apply does.           *)
(*                                                                         *)
(* The BOOLEAN constants switch one guard off each. README.md lists them.  *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Procs,           \* controllers
    N,               \* environments, in cohort order
    MaxCommands,     \* bound on commands issued
    WaveLease,       \* TRUE: one command at a time holds the wave
    GuardedSave,     \* TRUE: the record is saved only under the lease
    HeldFence,       \* TRUE: the renewal before a mutation covers the wave lease
    Stall,           \* TRUE: a process may stall between that and the mutation
    ResumeCheck,     \* TRUE: a resumed wave reads its plan before running it
    RollbackSticks,  \* TRUE: advance and stop refuse a wave that is rolling back
    RollbackCovers   \* TRUE: a rollback judges every environment by its plan,
                     \* also those left running or failed

VARIABLES
    rec,       \* the stored wave record
    lease,     \* the wave lease's holder
    envLease,  \* each environment's execution lease holder
    plans,     \* each environment's deploy and rollback plan
    new,       \* environments that have the new version
    pc, copy, cur,   \* each process's next step, record copy and environment
    commands,  \* commands issued so far
    asked,     \* history: a rollback was recorded
    stale,     \* history: a controller without the lease changed something
    repeated,  \* history: a finished plan ran, or its environment was deployed, again
    forward    \* history: a deployment ran after a rollback was recorded

vars == <<rec, lease, envLease, plans, new, pc, copy, cur, commands,
          asked, stale, repeated, forward>>
history == <<asked, stale, repeated, forward>>

Envs == 1..N
None == "none"
Terminal == {"succeeded", "failed", "rolled_back", "recovery"}
Statuses == Terminal \cup {"running", "awaiting", "stopped", "rolling_back"}
EnvStatuses == {"unstarted", "running", "awaiting", "succeeded", "failed",
                "skipped", "rolled_back"}
Pending == {"unstarted", "awaiting", "running"}
Kinds == {"deploy", "rollback"}
Records == [status : Statuses, env : [Envs -> EnvStatuses],
            plan : [Envs -> Kinds \cup {None}]]
Fresh == [status |-> "running", env |-> [e \in Envs |-> "unstarted"],
          plan |-> [e \in Envs |-> None]]

TypeOK ==
    /\ rec \in Records
    /\ lease \in Procs \cup {None}
    /\ envLease \in [Envs -> Procs \cup {None}]
    /\ plans \in [Envs -> [Kinds -> {None, "computed", "running", "succeeded",
                                         "failed", "cut"}]]
    /\ new \subseteq Envs
    /\ pc \in [Procs -> {"idle", "advance", "run", "rollback", "next", "start",
                         "fence", "mutate", "end", "capture", "release"}]
    /\ copy \in [Procs -> Records]
    /\ cur \in [Procs -> 0..N]
    /\ commands \in 0..MaxCommands
    /\ asked \in BOOLEAN /\ stale \in BOOLEAN
    /\ repeated \in BOOLEAN /\ forward \in BOOLEAN

Init ==
    /\ rec = Fresh
    /\ lease = None
    /\ envLease = [e \in Envs |-> None]
    /\ plans = [e \in Envs |-> [k \in Kinds |-> None]]
    /\ new = {}
    /\ pc = [p \in Procs |-> "idle"]
    /\ copy = [p \in Procs |-> Fresh]
    /\ cur = [p \in Procs |-> 0]
    /\ commands = 0
    /\ asked = FALSE /\ stale = FALSE /\ repeated = FALSE /\ forward = FALSE

-----------------------------------------------------------------------------
Go(p, step) == pc' = [pc EXCEPT ![p] = step]
Holds(p) == WaveLease => lease = p
PlanOf(r, e) == IF r.plan[e] = None THEN None ELSE plans[e][r.plan[e]]

\* persist: saves r and goes on to `step`, or gives up when the lease is gone.
Save(p, r, step) ==
    IF GuardedSave => Holds(p)
    THEN /\ rec' = r
         /\ copy' = [copy EXCEPT ![p] = r]
         /\ asked' = (asked \/ r.status = "rolling_back")
         /\ stale' = (stale \/ ~Holds(p))
         /\ Go(p, step)
    ELSE /\ Go(p, "release")
         /\ UNCHANGED <<rec, copy, asked, stale>>

\* refresh_wave_status and apply_fail_policy.
Refresh(r) ==
    IF r.status \in {"stopped", "rolled_back", "recovery"} THEN r
    ELSE [r EXCEPT !.status =
        IF \E e \in Envs : r.env[e] = "awaiting" THEN "awaiting"
        ELSE IF \E e \in Envs : r.env[e] \in Pending THEN "running"
        ELSE IF \E e \in Envs : r.env[e] = "failed" THEN "failed" ELSE "succeeded"]
Ended(r, e, ok) ==
    IF ok THEN Refresh([r EXCEPT !.env[e] = "succeeded"])
    ELSE [r EXCEPT !.status = "failed",
                   !.env = [o \in Envs |->
                       IF o = e THEN "failed"
                       ELSE IF o > e /\ @[o] = "unstarted" THEN "skipped" ELSE @[o]]]

-----------------------------------------------------------------------------
(* Time, crashes, and the reconciler.                                      *)

LeaseLapses ==
    /\ lease # None
    /\ lease' = None
    /\ UNCHANGED <<rec, envLease, plans, new, pc, copy, cur, commands, history>>

EnvLeaseLapses(e) ==
    /\ envLease[e] # None
    /\ envLease' = [envLease EXCEPT ![e] = None]
    /\ UNCHANGED <<rec, lease, plans, new, pc, copy, cur, commands, history>>

Forget(p) == copy' = [copy EXCEPT ![p] = Fresh] /\ cur' = [cur EXCEPT ![p] = 0]

Crash(p) ==
    /\ pc[p] # "idle"
    /\ Go(p, "idle")
    /\ Forget(p)
    /\ UNCHANGED <<rec, lease, envLease, plans, new, commands, history>>

\* fail_abandoned_plan (#1761): the plan fails, marked as cut off.
Recover(e, k) ==
    /\ plans[e][k] = "running"
    /\ envLease[e] = None
    /\ plans' = [plans EXCEPT ![e][k] = "cut"]
    /\ UNCHANGED <<rec, lease, envLease, new, pc, copy, cur, commands, history>>

\* An operator records what a cut-off run left behind.
Settle(e, k) ==
    /\ plans[e][k] = "cut"
    /\ envLease[e] = None
    /\ plans' = [plans EXCEPT ![e][k] = "failed"]
    /\ UNCHANGED <<rec, lease, envLease, new, pc, copy, cur, commands, history>>

-----------------------------------------------------------------------------
(* Commands.                                                               *)

Command(p, c) ==
    /\ pc[p] = "idle"
    /\ commands < MaxCommands
    /\ WaveLease => lease = None
    /\ commands' = commands + 1
    /\ lease' = IF WaveLease THEN p ELSE lease
    /\ copy' = [copy EXCEPT ![p] = rec]
    /\ Go(p, c)
    /\ UNCHANGED <<rec, envLease, plans, new, cur, history>>

Release(p) ==
    /\ pc[p] = "release"
    /\ lease' = IF lease = p THEN None ELSE lease
    /\ Go(p, "idle")
    /\ Forget(p)
    /\ UNCHANGED <<rec, envLease, plans, new, commands, history>>

Stop(p) ==
    /\ pc[p] = "idle"
    /\ commands < MaxCommands
    /\ lease = None
    /\ rec.status \notin Terminal
    /\ RollbackSticks => rec.status # "rolling_back"
    /\ commands' = commands + 1
    /\ rec' = [rec EXCEPT !.status = "stopped"]
    /\ UNCHANGED <<lease, envLease, plans, new, pc, copy, cur, history>>

-----------------------------------------------------------------------------
(* advance_locked.                                                         *)

Advance(p) ==
    \* A wave in recovery is judged again by the plan it waits for (#1762).
    LET r == IF copy[p].status \in {"stopped", "recovery"}
             THEN [copy[p] EXCEPT !.status = "running"] ELSE copy[p]
        open == {e \in Envs : r.env[e] \in Pending}
        e == CHOOSE x \in open : \A y \in open : x <= y
        found == PlanOf(r, e)
    IN
    /\ pc[p] = "advance"
    /\ IF r.status \in Terminal \/ (RollbackSticks /\ asked)
       THEN Go(p, "release") /\ UNCHANGED <<rec, copy, cur, plans, asked, stale>>
       ELSE IF open = {}
       THEN Save(p, Refresh(r), "release") /\ UNCHANGED <<cur, plans>>
       ELSE IF ResumeCheck /\ found \in {"succeeded", "failed"}
       THEN Save(p, Ended(r, e, found = "succeeded"), "release") /\ UNCHANGED <<cur, plans>>
       ELSE IF ResumeCheck /\ found \in {"running", "cut"}
       THEN /\ Save(p, [r EXCEPT !.status = "recovery", !.env[e] = "running"], "release")
            /\ UNCHANGED <<cur, plans>>
       ELSE IF r.plan[e] = "rollback"           \* refused: use wave rollback
       THEN Go(p, "release") /\ UNCHANGED <<rec, copy, cur, plans, asked, stale>>
       ELSE /\ cur' = [cur EXCEPT ![p] = e]
            /\ plans' = [plans EXCEPT ![e].deploy = IF @ = None THEN "computed" ELSE @]
            /\ Save(p, [r EXCEPT !.plan[e] = "deploy", !.env[e] = "awaiting"], "run")
    /\ UNCHANGED <<lease, envLease, new, commands, repeated, forward>>

\* The plan waits for its approval, or it runs.
Run(p) ==
    /\ pc[p] = "run"
    /\ \/ Save(p, [copy[p] EXCEPT !.status = "awaiting"], "release")
       \/ Save(p, [copy[p] EXCEPT !.status = "running", !.env[cur[p]] = "running"], "start")
    /\ UNCHANGED <<lease, envLease, plans, new, cur, commands, repeated, forward>>

-----------------------------------------------------------------------------
(* rollback_locked.                                                        *)

Rollback(p) ==
    /\ pc[p] = "rollback"
    /\ IF copy[p].status = "rolled_back"
       THEN Go(p, "release") /\ UNCHANGED <<rec, copy, asked, stale>>
       ELSE Save(p, [copy[p] EXCEPT !.status = "rolling_back"], "next")
    /\ UNCHANGED <<lease, envLease, plans, new, cur, commands, repeated, forward>>

Targets(r) == {e \in Envs :
    \/ r.env[e] \in {"succeeded", "awaiting"}
    \/ RollbackCovers /\ r.env[e] \in {"running", "failed"}}

\* release_reach (#1760): whether e has the new version, by its last plan and
\* by what is deployed there.
Reach(r, e) ==
    LET found == PlanOf(r, e) IN
    CASE found = None -> "absent"
      [] found = "running" -> "unknown"
      [] found = "computed" -> IF r.plan[e] = "rollback" THEN "present" ELSE "absent"
      [] found = "succeeded" -> IF r.plan[e] = "rollback" THEN "absent" ELSE "present"
      \* A cut-off rollback never recorded the old version.
      [] found = "cut" -> IF r.plan[e] = "rollback" THEN "present" ELSE "unknown"
      [] found = "failed" -> IF e \in new THEN "present" ELSE "absent"

\* The code passes over an unknown environment and settles the rest first.
NextTarget(p) ==
    LET r == copy[p]
        targets == Targets(r)
        present == {x \in targets : Reach(r, x) = "present"}
        e == CHOOSE x \in present : \A y \in present : x >= y
        recovery == Save(p, [r EXCEPT !.status = "recovery"], "release")
                    /\ UNCHANGED <<cur, plans>>
    IN
    /\ pc[p] = "next"
    /\ \/ /\ \E x \in targets : PlanOf(r, x) = "failed"  \* nobody recorded the version
          /\ recovery
       \/ IF present # {}
          THEN /\ cur' = [cur EXCEPT ![p] = e]
               /\ plans' = [plans EXCEPT ![e].rollback =
                                IF @ \in {None, "failed", "cut"} THEN "computed" ELSE @]
               /\ LET s == [r EXCEPT !.plan[e] = "rollback"] IN
                  \/ Save(p, s, "start")
                  \/ Save(p, [s EXCEPT !.status = "awaiting", !.env[e] = "awaiting"], "release")
          ELSE IF \E x \in targets : Reach(r, x) = "unknown"
          THEN recovery
          ELSE /\ Save(p, [r EXCEPT !.status = "rolled_back",
                                    !.env = [x \in Envs |->
                                        IF x \notin targets THEN @[x]
                                        ELSE IF r.plan[x] = "rollback" THEN "rolled_back"
                                        ELSE IF @[x] = "failed" THEN "failed"
                                        ELSE "skipped"]], "release")
               /\ UNCHANGED <<cur, plans>>
    /\ UNCHANGED <<lease, envLease, new, commands, repeated, forward>>

-----------------------------------------------------------------------------
(* One plan execution.                                                     *)

Kind(p) == copy[p].plan[cur[p]]

Start(p) ==
    LET e == cur[p] IN
    /\ pc[p] = "start"
    /\ IF envLease[e] # None \/ (ResumeCheck /\ plans[e][Kind(p)] # "computed")
       THEN Go(p, "release") /\ UNCHANGED <<envLease, plans, repeated>>
       ELSE /\ envLease' = [envLease EXCEPT ![e] = p]
            /\ repeated' = (repeated \/ plans[e][Kind(p)] = "succeeded")
            /\ plans' = [plans EXCEPT ![e][Kind(p)] = "running"]
            /\ Go(p, "fence")
    /\ UNCHANGED <<rec, lease, new, copy, cur, commands, asked, stale, forward>>

Fenced(p) == envLease[cur[p]] = p /\ (HeldFence => Holds(p))

Fence(p) ==
    /\ pc[p] = "fence"
    /\ Go(p, IF Fenced(p) THEN "mutate" ELSE "release")
    /\ UNCHANGED <<rec, lease, envLease, plans, new, copy, cur, commands, history>>

Mutate(p) ==
    LET e == cur[p]
        deploy == Kind(p) = "deploy"
    IN
    /\ pc[p] = "mutate"
    /\ IF Stall \/ Fenced(p)
       THEN /\ new' = IF deploy THEN new \cup {e} ELSE new \ {e}
            /\ stale' = (stale \/ ~Holds(p))
            /\ repeated' = (repeated \/ (deploy /\ rec.env[e] = "succeeded"))
            /\ forward' = (forward \/ (deploy /\ asked))
            /\ Go(p, "end")
       ELSE Go(p, "release") /\ UNCHANGED <<new, stale, repeated, forward>>
    /\ UNCHANGED <<rec, lease, envLease, plans, copy, cur, commands, asked>>

End(p, ok) ==
    LET e == cur[p] IN
    /\ pc[p] = "end"
    \* A failed plan restores what the environment had, under the same fence.
    /\ new' = IF ok \/ ~Fenced(p) THEN new
              ELSE IF Kind(p) = "deploy" THEN new \ {e} ELSE new \cup {e}
    /\ IF Fenced(p)
       THEN /\ plans' = [plans EXCEPT ![e][Kind(p)] = IF ok THEN "succeeded" ELSE "failed"]
            /\ envLease' = [envLease EXCEPT ![e] = None]
            /\ Go(p, "capture")
       ELSE Go(p, "release") /\ UNCHANGED <<plans, envLease>>
    /\ UNCHANGED <<rec, lease, copy, cur, commands, history>>

Capture(p) ==
    LET e == cur[p]
        r == copy[p]
        ok == plans[e][Kind(p)] = "succeeded"
    IN
    /\ pc[p] = "capture"
    /\ IF Kind(p) = "deploy" THEN Save(p, Ended(r, e, ok), "release")
       ELSE IF ok THEN Save(p, [r EXCEPT !.env[e] = "rolled_back"], "next")
       ELSE Save(p, [r EXCEPT !.status = "recovery", !.env[e] = "failed"], "release")
    /\ UNCHANGED <<lease, envLease, plans, new, cur, commands, repeated, forward>>

Next ==
    \/ LeaseLapses
    \/ \E e \in Envs : EnvLeaseLapses(e) \/ \E k \in Kinds : Recover(e, k) \/ Settle(e, k)
    \/ \E p \in Procs :
         \/ Crash(p) \/ Release(p) \/ Stop(p)
         \/ \E c \in {"advance", "rollback"} : Command(p, c)
         \/ Advance(p) \/ Run(p) \/ Rollback(p) \/ NextTarget(p)
         \/ Start(p) \/ Fence(p) \/ Mutate(p) \/ Capture(p)
         \/ \E ok \in BOOLEAN : End(p, ok)

Spec == Init /\ [][Next]_vars

Symmetry == Permutations(Procs)

-----------------------------------------------------------------------------
(* Safety.                                                                 *)

\* Only the holder of the wave lease saves the record or changes a target.
OnlyHolderActs == ~stale

\* A finished plan never runs again, and its environment is not deployed again.
NoRepeat == ~repeated

\* A wave that says it succeeded deployed every environment.
NoneSkipped == rec.status = "succeeded" => new = Envs

\* Once a rollback is recorded, nothing deploys the release again.
RollbackHolds == ~forward

\* A wave that says it rolled back left the new version nowhere.
RolledBackEverywhere == rec.status = "rolled_back" => new = {}
=============================================================================

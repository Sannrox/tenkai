------------------------ MODULE TopologyAvailability ------------------------
(***************************************************************************)
(* Waves and drills on one topology with min_available (#690, #834,        *)
(* ADR 0069).                                                              *)
(*                                                                         *)
(* Mirrors src/wave/execution.rs, src/topology.rs, src/topology_drill.rs   *)
(* and the held leases of src/apply/execution_lease.rs:                    *)
(*  - A wave step: Claim the topology lease, Check availability, Mark      *)
(*    claims the environment lease and leaves the plan running, Fence      *)
(*    renews both leases in one transaction, Mutate takes the replica      *)
(*    down, End records the outcome under the environment lease.           *)
(*  - A drill: Claim, Restore every leftover outage, Check, claim the      *)
(*    environment lease, renew the topology lease and check again,         *)
(*    TakeOut and PutBack under the environment lease.                     *)
(*  - Recover: the reconciler fails a plan whose controller is gone.       *)
(*  - Repair: an ordinary apply settles a replica that is down or cut off. *)
(*                                                                         *)
(* There is no clock: a lease may lapse at any step, and a process may     *)
(* stall between any two. The wave lease is left out: every wave step      *)
(* renews it with the topology lease, so it only forbids more.             *)
(*                                                                         *)
(* The BOOLEAN constants switch one guard off each. README.md lists them.  *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Procs,             \* controllers; each runs a wave step or a drill
    Replicas,
    MinAvailable,
    TopologyLease,     \* TRUE: a step holds the topology lease
    HeldFence,         \* TRUE: the lease renewal before a mutation covers it
    Stall,             \* TRUE: a process may stall between that and the mutation
    RunningCounts,     \* TRUE: a replica with a running plan is not available
    InterruptedCounts, \* TRUE: recovery stops counting a replica as healthy when
                       \* its run was cut off, until it is repaired
    DrillOrder         \* TRUE: a drill's environment lease lapses before its
                       \* topology lease, as claiming it first ensures

VARIABLES
    top,      \* the topology lease row
    env,      \* each replica's environment lease row
    health,   \* each replica's deployment_health
    plan,     \* each replica's last plan
    outage,   \* each replica's leftover drill record: the drill's process
    down,     \* history: replicas a mutation took down and none brought back
    pc,       \* each process's next step
    job       \* each process's replica

vars == <<top, env, health, plan, outage, down, pc, job>>

None == "none"
Nowhere == "none"
Free == [by |-> None, kind |-> None, live |-> FALSE]
Rows == [by : Procs \cup {None}, kind : {None, "wave", "drill"}, live : BOOLEAN]

TypeOK ==
    /\ top \in Rows
    /\ env \in [Replicas -> Rows]
    /\ health \in [Replicas -> {"healthy", "unhealthy", "unknown", "out"}]
    /\ plan \in [Replicas -> {"ended", "running", "interrupted"}]
    /\ outage \in [Replicas -> Procs \cup {None}]
    /\ down \subseteq Replicas
    /\ pc \in [Procs -> {"idle", "wCheck", "wMark", "wFence", "wMutate", "wEnd",
                         "wRelease", "dRestore", "dClaim", "dCheck", "dOut",
                         "dBack", "dRelease"}]
    /\ job \in [Procs -> Replicas \cup {Nowhere}]

Init ==
    /\ top = Free
    /\ env = [r \in Replicas |-> Free]
    /\ health = [r \in Replicas |-> "healthy"]
    /\ plan = [r \in Replicas |-> "ended"]
    /\ outage = [r \in Replicas |-> None]
    /\ down = {}
    /\ pc = [p \in Procs |-> "idle"]
    /\ job = [p \in Procs |-> Nowhere]

-----------------------------------------------------------------------------
Go(p, step) == pc' = [pc EXCEPT ![p] = step]

HasTop(p) == TopologyLease => top.by = p /\ top.live
HasEnv(p, k) == env[job[p]] = [by |-> p, kind |-> k, live |-> TRUE]


\* src/topology.rs: replica_availability and check_availability.
Available(r) ==
    /\ health[r] = "healthy"
    /\ RunningCounts => plan[r] # "running"
\* An unhealthy replica may still serve, so taking it needs the minimum too.
MayTake(r) ==
    \/ health[r] \notin {"healthy", "unhealthy"}
    \/ Cardinality({o \in Replicas \ {r} : Available(o)}) >= MinAvailable

-----------------------------------------------------------------------------
(* Time, crashes, and the reconciler.                                      *)

TopLapses ==
    /\ top.live
    /\ (DrillOrder /\ top.kind = "drill") =>
           ~(pc[top.by] \in {"dOut", "dBack"} /\ HasEnv(top.by, "drill"))
    /\ top' = Free
    /\ UNCHANGED <<env, health, plan, outage, down, pc, job>>

EnvLapses(r) ==
    /\ env[r].live
    /\ env' = [env EXCEPT ![r] = Free]
    /\ UNCHANGED <<top, health, plan, outage, down, pc, job>>

\* A stalled process simply takes no step.
Crash(p) ==
    /\ pc[p] # "idle"
    /\ Go(p, "idle")
    /\ job' = [job EXCEPT ![p] = Nowhere]
    /\ UNCHANGED <<top, env, health, plan, outage, down>>

\* fail_abandoned_plan (#1761): in one write under the environment lease, the
\* plan fails and a healthy replica stops counting as healthy.
Recover(r) ==
    /\ plan[r] = "running"
    /\ ~env[r].live
    /\ plan' = [plan EXCEPT ![r] = "interrupted"]
    /\ health' = [health EXCEPT ![r] =
                     IF InterruptedCounts /\ @ \in {"healthy", "out"} THEN "unhealthy" ELSE @]
    /\ UNCHANGED <<top, env, outage, down, pc, job>>

Repair(r) ==
    /\ r \in down \/ plan[r] = "interrupted"
    /\ plan[r] # "running"
    /\ ~env[r].live
    /\ down' = down \ {r}
    /\ plan' = [plan EXCEPT ![r] = "ended"]
    /\ health' = [health EXCEPT ![r] = "healthy"]
    /\ UNCHANGED <<top, env, outage, pc, job>>

-----------------------------------------------------------------------------
(* Both kinds.                                                             *)

Claim(p, r, k) ==
    /\ pc[p] = "idle"
    /\ TopologyLease => ~top.live
    /\ top' = IF TopologyLease THEN [by |-> p, kind |-> k, live |-> TRUE] ELSE top
    /\ job' = [job EXCEPT ![p] = r]
    /\ Go(p, IF k = "wave" THEN "wCheck" ELSE "dRestore")
    /\ UNCHANGED <<env, health, plan, outage, down>>

ReleaseTop(p) == top' = IF top.by = p /\ top.live THEN Free ELSE top
ReleaseEnv(p) ==
    env' = IF env[job[p]].by = p /\ env[job[p]].live
           THEN [env EXCEPT ![job[p]] = Free] ELSE env

Release(p) ==
    /\ pc[p] \in {"wRelease", "dRelease"}
    /\ ReleaseTop(p)
    /\ ReleaseEnv(p)
    /\ Go(p, "idle")
    /\ job' = [job EXCEPT ![p] = Nowhere]
    /\ UNCHANGED <<health, plan, outage, down>>

-----------------------------------------------------------------------------
(* A wave step.                                                            *)

WaveCheck(p) ==
    /\ pc[p] = "wCheck"
    /\ Go(p, IF MayTake(job[p]) THEN "wMark" ELSE "wRelease")
    /\ UNCHANGED <<top, env, health, plan, outage, down, job>>

\* A running plan is refused before a new one starts.
WaveMark(p) ==
    LET r == job[p] IN
    /\ pc[p] = "wMark"
    /\ IF env[r].live \/ plan[r] = "running"
       THEN Go(p, "wRelease") /\ UNCHANGED <<env, plan>>
       ELSE /\ env' = [env EXCEPT ![r] = [by |-> p, kind |-> "wave", live |-> TRUE]]
            /\ plan' = [plan EXCEPT ![r] = "running"]
            /\ Go(p, "wFence")
    /\ UNCHANGED <<top, health, outage, down, job>>

Fenced(p) == HasEnv(p, "wave") /\ (HeldFence => HasTop(p))

\* A lost lease leaves the plan running (#690).
WaveFence(p) ==
    /\ pc[p] = "wFence"
    /\ Go(p, IF Fenced(p) THEN "wMutate" ELSE "wRelease")
    /\ UNCHANGED <<top, env, health, plan, outage, down, job>>

WaveMutate(p) ==
    /\ pc[p] = "wMutate"
    /\ IF Stall \/ Fenced(p)
       THEN down' = down \cup {job[p]} /\ Go(p, "wEnd")
       ELSE UNCHANGED down /\ Go(p, "wRelease")
    /\ UNCHANGED <<top, env, health, plan, outage, job>>

\* The command ends well or not. Only a fenced controller records it.
WaveEnd(p, ok) ==
    LET r == job[p] IN
    /\ pc[p] = "wEnd"
    /\ down' = IF ok THEN down \ {r} ELSE down
    /\ IF Fenced(p)
       THEN /\ plan' = [plan EXCEPT ![r] = "ended"]
            /\ health' = [health EXCEPT ![r] = IF ok THEN "healthy" ELSE "unknown"]
       ELSE UNCHANGED <<plan, health>>
    /\ Go(p, "wRelease")
    /\ UNCHANGED <<top, env, outage, job>>

-----------------------------------------------------------------------------
(* A drill.                                                                *)

\* restore_incomplete: release the leftover lease by its token, then restore.
DrillRestore(p) ==
    /\ pc[p] = "dRestore"
    /\ IF \A r \in Replicas : outage[r] = None
       THEN /\ Go(p, IF MayTake(job[p]) /\ Available(job[p])
                     THEN "dClaim" ELSE "dRelease")
            /\ UNCHANGED <<env, health, outage>>
       ELSE \E r \in {o \in Replicas : outage[o] # None} :
              IF env[r].live /\ ~(env[r].by = outage[r] /\ env[r].kind = "drill")
              THEN Go(p, "dRelease") /\ UNCHANGED <<env, health, outage>>
              ELSE /\ env' = [env EXCEPT ![r] = Free]
                   /\ health' = [health EXCEPT ![r] = IF @ = "out" THEN "healthy" ELSE @]
                   /\ outage' = [outage EXCEPT ![r] = None]
                   /\ UNCHANGED pc
    /\ UNCHANGED <<top, plan, down, job>>

DrillClaim(p) ==
    /\ pc[p] = "dClaim"
    /\ IF env[job[p]].live
       THEN Go(p, "dRelease") /\ UNCHANGED env
       ELSE /\ env' = [env EXCEPT ![job[p]] = [by |-> p, kind |-> "drill", live |-> TRUE]]
            /\ Go(p, "dCheck")
    /\ UNCHANGED <<top, health, plan, outage, down, job>>

DrillCheck(p) ==
    /\ pc[p] = "dCheck"
    /\ Go(p, IF HasTop(p) /\ Available(job[p]) /\ MayTake(job[p])
             THEN "dOut" ELSE "dRelease")
    /\ UNCHANGED <<top, env, health, plan, outage, down, job>>

DrillOut(p) ==
    /\ pc[p] = "dOut"
    /\ IF HasEnv(p, "drill")
       THEN /\ health' = [health EXCEPT ![job[p]] = "out"]
            /\ outage' = [outage EXCEPT ![job[p]] = p]
            /\ Go(p, "dBack")
       ELSE Go(p, "dRelease") /\ UNCHANGED <<health, outage>>
    /\ UNCHANGED <<top, env, plan, down, job>>

DrillBack(p) ==
    /\ pc[p] = "dBack"
    /\ IF HasEnv(p, "drill")
       THEN /\ health' = [health EXCEPT ![job[p]] = IF @ = "out" THEN "healthy" ELSE @]
            /\ outage' = [outage EXCEPT ![job[p]] = None]
       ELSE UNCHANGED <<health, outage>>
    /\ Go(p, "dRelease")
    /\ UNCHANGED <<top, env, plan, down, job>>

Next ==
    \/ TopLapses
    \/ \E r \in Replicas : EnvLapses(r) \/ Recover(r) \/ Repair(r)
    \/ \E p \in Procs :
         \/ Crash(p) \/ Release(p)
         \/ \E r \in Replicas, k \in {"wave", "drill"} : Claim(p, r, k)
         \/ WaveCheck(p) \/ WaveMark(p) \/ WaveFence(p) \/ WaveMutate(p)
         \/ \E ok \in BOOLEAN : WaveEnd(p, ok)
         \/ DrillRestore(p) \/ DrillClaim(p) \/ DrillCheck(p)
         \/ DrillOut(p) \/ DrillBack(p)

Spec == Init /\ [][Next]_vars

Symmetry == Permutations(Procs) \cup Permutations(Replicas)

-----------------------------------------------------------------------------
\* Waves and drills never leave fewer than MinAvailable replicas serving.
KeepsMinimum ==
    Cardinality({r \in Replicas : r \notin down /\ health[r] # "out"}) >= MinAvailable
=============================================================================

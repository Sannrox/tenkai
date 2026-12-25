---------------------------- MODULE SpokeStandby ----------------------------
(***************************************************************************)
(* Spoke standby promotion and generation fencing (#695, ADR 0066).        *)
(*                                                                         *)
(* Mirrors src/spoke_standby.rs and the SQLite store's grant_lease:        *)
(*  - A copy is one SQLite file: the first spoke's store or a restored     *)
(*    backup. Restore makes a new copy; the old one may keep running.      *)
(*  - A writer is one holder on one copy.                                  *)
(*  - Acquire: SpokeNode::acquire. Renews the holder's own live lease at   *)
(*    the same generation, or takes a lapsed one at generation + 1.        *)
(*  - Claim, Confirm, Commit: promote_on_disk. Claim takes the shared lock *)
(*    and turns its token into a generation floor; Confirm renews it;      *)
(*    Commit is takeover_expired_lease at exactly that generation.         *)
(*  - Begin, Effect, Receipt: one apply. Begin needs the leader role and   *)
(*    no receipt in this copy. The runtime admits the effect unless it has *)
(*    seen a later generation. The store takes the receipt only under the  *)
(*    live lease.                                                          *)
(*                                                                         *)
(* Real applies have no fence at the runtime. Right before the effect they *)
(* renew the lease, and src/spoke_fence.rs reads the shared lock folder.   *)
(* FolderCheck guards Begin with both. Stall lets the effect come later;   *)
(* without it the check holds at the effect too.                           *)
(*                                                                         *)
(* There is no clock: any live lease, lock claim or role may lapse at any  *)
(* step, and any writer may stall between any two steps. That allows every *)
(* clock and pause, and more.                                              *)
(*                                                                         *)
(* The BOOLEAN constants switch one guard off each. README.md lists them.  *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Holders,            \* configured spoke names
    Steps,              \* receipt ids
    MaxCopies,          \* bound on store copies, the first included
    MaxEpoch,           \* bound on shared lock tokens
    Shift,              \* generations per epoch (2^32 in the code)
    SharedLock,         \* TRUE: every promotion claims one lock directory;
                        \* FALSE: each copy has its own, as with a witness only
    EpochFloor,         \* TRUE: a promotion starts at its lock token's epoch
    RuntimeFence,       \* TRUE: the runtime refuses an older generation
    FolderCheck,        \* TRUE: an apply needs a live lease from the lock's last epoch
    Stall,              \* TRUE: a writer may stall between that check and its effect
    ReceiptCheck,       \* TRUE: a step with a receipt in the store is skipped
    PromoteBeforeWrite  \* TRUE: a restored copy is written only once promoted

VARIABLES
    copies,     \* number of copies made so far; copy 1 is the first store
    lease,      \* each copy's lease row
    receipts,   \* each copy's recorded steps
    promoted,   \* copies that are the first store or were promoted
    backup,     \* the last shipped backup: a lease row and receipts
    lock,       \* each lock directory: last token, and whether its claim is live
    claim,      \* each writer's promotion: "none", "claimed", "confirmed"
    role,       \* each writer's generation while it leads, else 0
    work,       \* each writer's apply in flight
    highest,    \* the latest generation the runtime has seen
    effects,    \* history: <<gen, writer>> for each executed step
    replayed,   \* history: steps executed though the copy held the receipt
    receding    \* history: a step ran at an older generation than one before

vars == <<copies, lease, receipts, promoted, backup, lock, claim, role, work,
          highest, effects, replayed, receding>>

Copies == 1..MaxCopies
Writers == Copies \X Holders
MaxGen == (MaxEpoch + 1) * Shift - 1
NoLease == [owner |-> "none", gen |-> 0, live |-> FALSE]
NoClaim == [phase |-> "none", token |-> 0, gen |-> 0]
Idle == [phase |-> "idle", step |-> "none", gen |-> 0]
Max(a, b) == IF a > b THEN a ELSE b
Exists(c) == c <= copies
Dir(c) == IF SharedLock THEN 1 ELSE c        \* the lock directory c promotes with

Leases == [owner : Holders \cup {"none"}, gen : 0..MaxGen, live : BOOLEAN]

TypeOK ==
    /\ copies \in Copies
    /\ lease \in [Copies -> Leases]
    /\ receipts \in [Copies -> SUBSET Steps]
    /\ promoted \subseteq Copies
    /\ backup \in [taken : BOOLEAN, lease : Leases, receipts : SUBSET Steps]
    /\ lock \in [Copies -> [token : 0..MaxEpoch, live : BOOLEAN]]
    /\ claim \in [Writers -> [phase : {"none", "claimed", "confirmed"},
                              token : 0..MaxEpoch, gen : 0..MaxGen]]
    /\ role \in [Writers -> 0..MaxGen]
    /\ work \in [Writers -> [phase : {"idle", "begun", "done"},
                             step : Steps \cup {"none"}, gen : 0..MaxGen]]
    /\ highest \in 0..MaxGen
    /\ effects \subseteq (0..MaxGen) \X Writers
    /\ replayed \subseteq Steps
    /\ receding \in BOOLEAN

Init ==
    /\ copies = 1
    /\ lease = [c \in Copies |-> NoLease]
    /\ receipts = [c \in Copies |-> {}]
    /\ promoted = {1}
    /\ backup = [taken |-> FALSE, lease |-> NoLease, receipts |-> {}]
    /\ lock = [c \in Copies |-> [token |-> 0, live |-> FALSE]]
    /\ claim = [w \in Writers |-> NoClaim]
    /\ role = [w \in Writers |-> 0]
    /\ work = [w \in Writers |-> Idle]
    /\ highest = 0
    /\ effects = {}
    /\ replayed = {}
    /\ receding = FALSE

history == <<effects, replayed, receding>>

-----------------------------------------------------------------------------
(* Backups and time.                                                       *)

Ship(c) ==
    /\ Exists(c)
    /\ backup' = [taken |-> TRUE, lease |-> lease[c], receipts |-> receipts[c]]
    /\ UNCHANGED <<copies, lease, receipts, promoted, lock, claim, role, work,
                   highest, history>>

Restore ==
    /\ backup.taken
    /\ copies < MaxCopies
    /\ copies' = copies + 1
    /\ lease' = [lease EXCEPT ![copies + 1] = backup.lease]
    /\ receipts' = [receipts EXCEPT ![copies + 1] = backup.receipts]
    /\ UNCHANGED <<promoted, backup, lock, claim, role, work, highest, history>>

LeaseLapses(c) ==
    /\ lease[c].live
    /\ lease' = [lease EXCEPT ![c].live = FALSE]
    /\ UNCHANGED <<copies, receipts, promoted, backup, lock, claim, role, work,
                   highest, history>>

LockLapses(d) ==
    /\ lock[d].live
    /\ lock' = [lock EXCEPT ![d].live = FALSE]
    /\ UNCHANGED <<copies, lease, receipts, promoted, backup, claim, role, work,
                   highest, history>>

\* The process dies or its local deadline passes. Work in flight is lost with
\* a crash; a stalled writer simply takes no step.
Crash(w) ==
    /\ \/ role[w] # 0
       \/ claim[w] # NoClaim
       \/ work[w] # Idle
    /\ role' = [role EXCEPT ![w] = 0]
    /\ claim' = [claim EXCEPT ![w] = NoClaim]
    /\ work' = [work EXCEPT ![w] = Idle]
    /\ UNCHANGED <<copies, lease, receipts, promoted, backup, lock, highest,
                   history>>

-----------------------------------------------------------------------------
(* Leading.                                                                *)

Lead(w, g) ==
    /\ lease' = [lease EXCEPT ![w[1]] = [owner |-> w[2], gen |-> g, live |-> TRUE]]
    /\ role' = [role EXCEPT ![w] = g]

Acquire(w) ==
    LET c == w[1] IN
    /\ Exists(c)
    /\ PromoteBeforeWrite => c \in promoted
    /\ \/ lease[c].live /\ lease[c].owner = w[2] /\ Lead(w, lease[c].gen)
       \/ /\ ~lease[c].live
          /\ (lease[c].gen + 1) % Shift # 0     \* 2^32 takeovers in one epoch
          /\ Lead(w, lease[c].gen + 1)
    /\ UNCHANGED <<copies, receipts, promoted, backup, lock, claim, work,
                   highest, history>>

Claim(w) ==
    LET c == w[1]
        token == lock[Dir(c)].token + 1
        next == lease[c].gen + 1
    IN
    /\ Exists(c)
    /\ claim[w] = NoClaim
    /\ ~lease[c].live
    /\ ~lock[Dir(c)].live
    /\ token <= MaxEpoch
    /\ next < (token + 1) * Shift               \* the ceiling check
    /\ lock' = [lock EXCEPT ![Dir(c)] = [token |-> token, live |-> TRUE]]
    /\ claim' = [claim EXCEPT ![w] =
                    [phase |-> "claimed", token |-> token,
                     gen |-> IF EpochFloor THEN Max(token * Shift, next) ELSE next]]
    /\ UNCHANGED <<copies, lease, receipts, promoted, backup, role, work,
                   highest, history>>

Confirm(w) ==
    /\ claim[w].phase = "claimed"
    /\ IF lock[Dir(w[1])].live /\ lock[Dir(w[1])].token = claim[w].token
       THEN claim' = [claim EXCEPT ![w].phase = "confirmed"]
       ELSE claim' = [claim EXCEPT ![w] = NoClaim]
    /\ UNCHANGED <<copies, lease, receipts, promoted, backup, lock, role, work,
                   highest, history>>

\* The claim may lapse and a later promotion may start before this commits.
Commit(w) ==
    LET c == w[1] IN
    /\ claim[w].phase = "confirmed"
    /\ IF ~lease[c].live /\ claim[w].gen > lease[c].gen
       THEN Lead(w, claim[w].gen) /\ promoted' = promoted \cup {c}
       ELSE UNCHANGED <<lease, role, promoted>>
    /\ claim' = [claim EXCEPT ![w] = NoClaim]
    /\ lock' = IF lock[Dir(c)].token = claim[w].token
               THEN [lock EXCEPT ![Dir(c)].live = FALSE] ELSE lock
    /\ UNCHANGED <<copies, receipts, backup, work, highest, history>>

-----------------------------------------------------------------------------
(* Applying.                                                               *)

\* The lease renewal and the folder read of src/spoke_fence.rs.
Checked(w, g) ==
    LET c == w[1] IN
    /\ lease[c] = [owner |-> w[2], gen |-> g, live |-> TRUE]
    /\ g \div Shift = lock[Dir(c)].token

Begin(w, s) ==
    /\ role[w] # 0
    /\ work[w] = Idle
    /\ FolderCheck => Checked(w, role[w])
    /\ ReceiptCheck => s \notin receipts[w[1]]
    /\ work' = [work EXCEPT ![w] = [phase |-> "begun", step |-> s, gen |-> role[w]]]
    /\ UNCHANGED <<copies, lease, receipts, promoted, backup, lock, claim, role,
                   highest, history>>

Effect(w) ==
    LET g == work[w].gen
        s == work[w].step
    IN
    /\ work[w].phase = "begun"
    /\ (FolderCheck /\ ~Stall) => Checked(w, g)
    /\ IF RuntimeFence /\ g < highest
       THEN /\ work' = [work EXCEPT ![w] = Idle]
            /\ UNCHANGED <<highest, history>>
       ELSE /\ work' = [work EXCEPT ![w].phase = "done"]
            /\ highest' = Max(highest, g)
            /\ effects' = effects \cup {<<g, w>>}
            /\ replayed' = IF s \in receipts[w[1]] THEN replayed \cup {s} ELSE replayed
            /\ receding' = (receding \/ g < highest)
    /\ UNCHANGED <<copies, lease, receipts, promoted, backup, lock, claim, role>>

Receipt(w) ==
    LET c == w[1] IN
    /\ work[w].phase = "done"
    /\ receipts' = IF lease[c].live /\ lease[c].owner = w[2] /\ lease[c].gen = work[w].gen
                   THEN [receipts EXCEPT ![c] = @ \cup {work[w].step}]
                   ELSE receipts
    /\ work' = [work EXCEPT ![w] = Idle]
    /\ UNCHANGED <<copies, lease, promoted, backup, lock, claim, role, highest,
                   history>>

Next ==
    \/ Restore
    \/ \E c \in Copies : Ship(c) \/ LeaseLapses(c) \/ LockLapses(c)
    \/ \E w \in Writers :
         \/ Crash(w) \/ Acquire(w) \/ Claim(w) \/ Confirm(w) \/ Commit(w)
         \/ Effect(w) \/ Receipt(w)
         \/ \E s \in Steps : Begin(w, s)

Spec == Init /\ [][Next]_vars

\* Holders are interchangeable, and so are steps.
Symmetry == Permutations(Holders) \cup Permutations(Steps)

-----------------------------------------------------------------------------
(* Safety.                                                                 *)

\* No two writers execute under one generation.
OneWriterPerGeneration ==
    \A a, b \in effects : a[1] = b[1] => a[2] = b[2]

\* No writer executes a step whose receipt its own store holds.
NoReceiptReplay == replayed = {}

\* Once the runtime has run a later generation, no earlier one runs.
NoStaleEffect == ~receding
=============================================================================

------------------------- MODULE SpokeStandbyProofs -------------------------
(***************************************************************************)
(* Proof that spoke standby promotion is safe at every size (#1736).       *)
(*                                                                         *)
(* The model checker explores SpokeStandby within small bounds. Here       *)
(* Holders and Steps are any sets, and MaxCopies, MaxEpoch and Shift are   *)
(* any numbers. A violation would happen after finitely many steps, so     *)
(* within some MaxCopies and MaxEpoch: proving every value covers runs     *)
(* without a bound.                                                        *)
(*                                                                         *)
(* `python3 scripts/ci/prove_lease.py` checks this with the TLA+ proof    *)
(* system. TLC never reads this module.                                    *)
(***************************************************************************)
EXTENDS SpokeStandby, TLAPS

ASSUME Sizes ==
    /\ "none" \notin Holders
    /\ "none" \notin Steps
    /\ MaxCopies \in Nat /\ MaxCopies > 0
    /\ MaxEpoch \in Nat
    /\ Shift \in Nat /\ Shift > 0

\* The guards every theorem needs. What refuses an overtaken writer differs
\* between the documented protocol and the code, so the theorems assume that.
ASSUME OneLock == SharedLock = TRUE
ASSUME StartsAtEpoch == EpochFloor = TRUE
ASSUME WritesOncePromoted == PromoteBeforeWrite = TRUE
ASSUME SkipsRecorded == ReceiptCheck = TRUE

-----------------------------------------------------------------------------
(* Generations and epochs. Nothing below this section divides.             *)

Gens == 0..MaxGen
Epoch(g) == g \div Shift

LEMMA Product == \A a, b \in Nat : a * b \in Nat
OBVIOUS

LEMMA Product == \A a, b \in Nat : a * b \in Nat
OBVIOUS

LEMMA Product == \A a, b \in Nat : a * b \in Nat
OBVIOUS

LEMMA EpochDef ==
    ASSUME NEW g \in Nat
    PROVE  /\ Epoch(g) \in Nat
           /\ Epoch(g) * Shift <= g
           /\ g < (Epoch(g) + 1) * Shift
           /\ g % Shift # 0 => Epoch(g) * Shift < g
BY Sizes DEF Epoch

LEMMA EpochOrder ==
    ASSUME NEW a \in Nat, NEW b \in Nat, a * Shift < (b + 1) * Shift
    PROVE  a <= b
<1> SUFFICES ASSUME a > b PROVE FALSE
  OBVIOUS
<1> DEFINE k == a - (b + 1)
<1>1. k \in Nat /\ a = (b + 1) + k
  OBVIOUS
<1> HIDE DEF k
<1>2. a * Shift = (b + 1) * Shift + k * Shift
  BY <1>1, Sizes
<1>3. k * Shift \in Nat /\ (b + 1) * Shift \in Nat
  BY <1>1, Sizes
<1> QED BY <1>2, <1>3

LEMMA EpochIs ==
    ASSUME NEW g \in Nat, NEW t \in Nat, t * Shift <= g, g < (t + 1) * Shift
    PROVE  Epoch(g) = t
<1>0. Epoch(g) \in Nat /\ t + 1 \in Nat /\ Epoch(g) + 1 \in Nat
  BY EpochDef
<1>1. t * Shift \in Nat /\ (t + 1) * Shift \in Nat
      /\ Epoch(g) * Shift \in Nat /\ (Epoch(g) + 1) * Shift \in Nat
  BY <1>0, Product, Sizes
<1>2. Epoch(g) <= t
  BY <1>1, EpochDef, EpochOrder
<1>3. t <= Epoch(g)
  BY <1>1, EpochDef, EpochOrder
<1> QED BY <1>2, <1>3, EpochDef

LEMMA EpochGrows ==
    ASSUME NEW g \in Nat, NEW h \in Nat, g <= h
    PROVE  Epoch(g) <= Epoch(h)
<1>0. Epoch(g) \in Nat /\ Epoch(h) + 1 \in Nat
  BY EpochDef
<1>1. Epoch(g) * Shift \in Nat /\ (Epoch(h) + 1) * Shift \in Nat
  BY <1>0, Product, Sizes
<1>2. Epoch(g) * Shift < (Epoch(h) + 1) * Shift
  BY <1>1, EpochDef
<1> QED BY <1>2, EpochDef, EpochOrder

LEMMA EpochKept ==
    ASSUME NEW g \in Nat, (g + 1) % Shift # 0
    PROVE  Epoch(g + 1) = Epoch(g)
<1> DEFINE e == Epoch(g + 1)
<1>1. e \in Nat /\ e * Shift < g + 1 /\ g + 1 < (e + 1) * Shift
  BY EpochDef
<1>2. e * Shift \in Nat /\ (e + 1) * Shift \in Nat
  BY <1>1, Sizes
<1>3. e * Shift <= g /\ g < (e + 1) * Shift
  BY <1>1, <1>2
<1> QED BY <1>1, <1>3, EpochIs

LEMMA EpochBound ==
    ASSUME NEW g \in Nat, Epoch(g) <= MaxEpoch
    PROVE  g \in Gens
BY Sizes DEF Epoch, Gens, MaxGen

LEMMA EpochStart ==
    ASSUME NEW t \in Nat, NEW g \in Nat, g < (t + 1) * Shift
    PROVE  Max(t * Shift, g) \in Nat /\ Epoch(Max(t * Shift, g)) = t
<1>1. t * Shift \in Nat /\ (t + 1) * Shift = t * Shift + Shift
  BY Sizes
<1>2. /\ Max(t * Shift, g) \in Nat
      /\ t * Shift <= Max(t * Shift, g)
      /\ Max(t * Shift, g) < (t + 1) * Shift
  BY <1>1, Sizes DEF Max
<1> QED BY <1>2, EpochIs

-----------------------------------------------------------------------------
(* What every step preserves. A generation belongs to an epoch, and only   *)
(* the copy last promoted with that epoch's lock token issues from it.     *)

\* Writer w leads, applies, or has executed under generation g.
Held(g, w) ==
    \/ g # 0 /\ role[w] = g
    \/ work[w].phase # "idle" /\ work[w].gen = g
    \/ <<g, w>> \in effects

Token == lock[1].token
Promoting(w) == claim[w].phase # "none"

CopiesExist ==
    /\ \A c \in promoted : c <= copies
    /\ \A w \in Writers : Promoting(w) => w[1] <= copies

HeldFromLease ==
    \A w \in Writers, g \in Gens : Held(g, w) => w[1] \in promoted /\ g <= lease[w[1]].gen

LeaseHeldByOwner ==
    \A w \in Writers, g \in Gens :
        Held(g, w) /\ g = lease[w[1]].gen => w[2] = lease[w[1]].owner

EpochsApart ==
    /\ \A c, d \in promoted : c # d => Epoch(lease[c].gen) # Epoch(lease[d].gen)
    /\ \A w \in Writers, c \in promoted, g \in Gens :
         Held(g, w) /\ c # w[1] => Epoch(g) # Epoch(lease[c].gen)

EpochsIssued ==
    /\ \A c \in Copies : Epoch(lease[c].gen) <= Token
    /\ Epoch(backup.lease.gen) <= Token

\* Until it commits, nothing else is in a promotion's epoch.
ClaimsFresh ==
    \A w \in Writers : Promoting(w) =>
        /\ claim[w].token <= Token
        /\ Epoch(claim[w].gen) = claim[w].token
        /\ \A c \in promoted : Epoch(lease[c].gen) # claim[w].token
        /\ \A v \in Writers, g \in Gens : Held(g, v) => Epoch(g) # claim[w].token
        /\ \A v \in Writers : v # w /\ Promoting(v) => claim[v].token # claim[w].token

HeldOnce ==
    \A v, w \in Writers, g \in Gens : Held(g, v) /\ Held(g, w) => v = w

Ran ==
    /\ \A w \in Writers : work[w].phase = "done" => work[w].gen <= highest
    /\ highest = 0 \/ \E w \in Writers : <<highest, w>> \in effects

\* A step recorded while a writer was about to run it was recorded later.
RecordedLater ==
    \A w \in Writers : work[w].phase = "begun" /\ work[w].step \in receipts[w[1]] =>
        work[w].gen < lease[w[1]].gen /\ work[w].gen < highest

Core == /\ CopiesExist /\ HeldFromLease /\ LeaseHeldByOwner /\ EpochsApart
        /\ EpochsIssued /\ ClaimsFresh /\ HeldOnce

Inv == TypeOK /\ Core /\ Ran /\ RecordedLater

\* Work under way names a step.
StepNamed == \A w \in Writers : work[w].phase # "idle" => work[w].step \in Steps

LEMMA MaxGenType == MaxGen \in Nat /\ 0 \in Gens
<1>1. MaxEpoch + 1 \in Nat /\ (MaxEpoch + 1) * Shift \in Nat
  BY Sizes, Product
<1>2. (MaxEpoch + 1) * Shift # 0
  BY Sizes
<1> QED BY <1>1, <1>2 DEF MaxGen, Gens

LEMMA Types ==
    ASSUME TypeOK
    PROVE  /\ copies \in Nat
           /\ Token \in 0..MaxEpoch
           /\ \A c \in Copies : lease[c].gen \in Gens
           /\ backup.lease.gen \in Gens
           /\ \A w \in Writers : claim[w].token \in 0..MaxEpoch /\ claim[w].gen \in Gens
           /\ \A w \in Writers : w[1] \in Copies /\ w[2] \in Holders /\ w = <<w[1], w[2]>>
BY Sizes DEF TypeOK, Copies, Writers, Leases, Gens, Token

LEMMA Lapsed ==
    /\ \A r \in Leases : [r EXCEPT !.live = FALSE] \in Leases
    /\ \A r \in [token : 0..MaxEpoch, live : BOOLEAN] :
         [r EXCEPT !.live = FALSE] \in [token : 0..MaxEpoch, live : BOOLEAN]
BY DEF Leases

\* A step that takes no lease and claims no lock token.
LEMMA Frame ==
    ASSUME TypeOK, TypeOK', Core,
           promoted' = promoted, Token' = Token, copies <= copies',
           \A c \in promoted : lease'[c].gen = lease[c].gen /\ lease'[c].owner = lease[c].owner,
           \A c \in Copies : Epoch(lease'[c].gen) <= Token,
           Epoch(backup'.lease.gen) <= Token,
           \A w \in Writers : Promoting(w)' =>
               Promoting(w) /\ claim'[w].token = claim[w].token /\ claim'[w].gen = claim[w].gen,
           \A w \in Writers, g \in Gens : Held(g, w)' => Held(g, w)
    PROVE  Core'
<1>0. /\ copies \in Nat /\ copies' \in Nat
      /\ \A w \in Writers : w[1] \in Nat
      /\ \A c \in promoted : c \in Nat
  BY Sizes DEF TypeOK, Copies, Writers
<1>1. CopiesExist'
  BY <1>0 DEF Core, CopiesExist
<1>2. HeldFromLease'
  BY DEF Core, HeldFromLease
<1>3. LeaseHeldByOwner'
  BY DEF Core, HeldFromLease, LeaseHeldByOwner
<1>4. EpochsApart'
  BY DEF Core, EpochsApart
<1>5. EpochsIssued'
  BY DEF EpochsIssued
<1>6. ClaimsFresh'
  BY DEF Core, ClaimsFresh
<1>7. HeldOnce'
  BY DEF Core, HeldOnce
<1> QED BY <1>1, <1>2, <1>3, <1>4, <1>5, <1>6, <1>7 DEF Core

\* Writer w takes or renews its copy's lease under generation g, which no
\* other writer has, in an epoch no other copy is in.
LEMMA Leads ==
    ASSUME TypeOK, TypeOK', Core,
           NEW w \in Writers, NEW g \in Gens,
           w[1] <= copies, copies' = copies, backup' = backup, Token' = Token,
           promoted' = promoted \cup {w[1]},
           lease'[w[1]].gen = g, lease'[w[1]].owner = w[2],
           \A c \in Copies : c # w[1] => lease'[c] = lease[c],
           lease[w[1]].gen <= g, Epoch(g) <= Token,
           \A v \in Writers : Held(g, v) => v = w,
           \A c \in promoted : c # w[1] => Epoch(lease[c].gen) # Epoch(g),
           \A v \in Writers, h \in Gens : Held(h, v) /\ v[1] # w[1] => Epoch(h) # Epoch(g),
           \A v \in Writers : Promoting(v)' =>
               /\ Promoting(v) /\ claim'[v].token = claim[v].token /\ claim'[v].gen = claim[v].gen
               /\ claim[v].token # Epoch(g),
           \A v \in Writers, h \in Gens : Held(h, v)' => Held(h, v) \/ (v = w /\ h = g)
    PROVE  Core'
<1>0. /\ copies \in Nat
      /\ \A v \in Writers : v[1] \in Copies
      /\ \A c \in promoted : c \in Copies
      /\ \A h \in Gens : h \in Nat
      /\ \A c \in Copies : lease[c].gen \in Gens
  BY Types, Sizes DEF TypeOK, Copies, Gens
<1>1. CopiesExist'
  BY <1>0 DEF Core, CopiesExist
<1>2. HeldFromLease'
  <2> SUFFICES ASSUME NEW v \in Writers, NEW h \in Gens, Held(h, v)'
               PROVE  v[1] \in promoted' /\ h <= lease'[v[1]].gen
    BY DEF HeldFromLease
  <2>1. CASE v = w /\ h = g
    BY <1>0, <2>1
  <2>2. CASE Held(h, v)
    BY <1>0, <2>2 DEF Core, HeldFromLease
  <2> QED BY <2>1, <2>2
<1>3. LeaseHeldByOwner'
  BY <1>0 DEF Core, LeaseHeldByOwner
<1>4. EpochsApart'
  <2>1. ASSUME NEW c \in promoted', NEW d \in promoted', c # d
        PROVE  Epoch(lease'[c].gen) # Epoch(lease'[d].gen)
    BY <1>0, <2>1 DEF Core, EpochsApart
  <2>2. ASSUME NEW v \in Writers, NEW c \in promoted', NEW h \in Gens, Held(h, v)', c # v[1]
        PROVE  Epoch(h) # Epoch(lease'[c].gen)
    BY <1>0, <2>2 DEF Core, EpochsApart, HeldFromLease
  <2> QED BY <2>1, <2>2 DEF EpochsApart
<1>5. EpochsIssued'
  BY <1>0 DEF Core, EpochsIssued
<1>6. ClaimsFresh'
  BY <1>0 DEF Core, ClaimsFresh
<1>7. HeldOnce'
  BY <1>0 DEF Core, HeldOnce
<1> QED BY <1>1, <1>2, <1>3, <1>4, <1>5, <1>6, <1>7 DEF Core

LEMMA ShipInv ==
    ASSUME Inv, NEW c \in Copies, Ship(c)
    PROVE  Inv'
<1>1. TypeOK'
  BY MaxGenType, Sizes DEF Inv, TypeOK, Copies, Writers, Leases, Gens, Ship, history
<1>2. \A v \in Writers, g \in Gens : Held(g, v)' => Held(g, v)
  BY DEF Inv, TypeOK, Held, Ship, history
<1>3. /\ promoted' = promoted /\ copies <= copies' /\ Token' = Token
      /\ \A c \in promoted : lease'[c].gen = lease[c].gen /\ lease'[c].owner = lease[c].owner
      /\ \A c \in Copies : Epoch(lease'[c].gen) <= Token
      /\ Epoch(backup'.lease.gen) <= Token
  BY Types, Sizes DEF Inv, TypeOK, Core, CopiesExist, EpochsIssued, Copies, Leases, Token, Ship, history
<1>4. \A v \in Writers : Promoting(v)' =>
        Promoting(v) /\ claim'[v].token = claim[v].token /\ claim'[v].gen = claim[v].gen
  BY DEF Inv, TypeOK, Promoting, Ship, history
<1>5. Core'
  BY <1>1, <1>2, <1>3, <1>4, Frame DEF Inv
<1>6. Ran'
  BY DEF Inv, Ran, Ship, history
<1>7. RecordedLater'
  BY DEF Inv, RecordedLater, Ship, history
<1> QED BY <1>1, <1>5, <1>6, <1>7 DEF Inv

LEMMA RestoreInv ==
    ASSUME Inv, Restore
    PROVE  Inv'
<1>1. TypeOK'
  BY MaxGenType, Sizes DEF Inv, TypeOK, Copies, Writers, Leases, Gens, Restore, history
<1>2. \A v \in Writers, g \in Gens : Held(g, v)' => Held(g, v)
  BY DEF Inv, TypeOK, Held, Restore, history
<1>3. /\ promoted' = promoted /\ copies <= copies' /\ Token' = Token
      /\ \A c \in promoted : lease'[c].gen = lease[c].gen /\ lease'[c].owner = lease[c].owner
      /\ \A c \in Copies : Epoch(lease'[c].gen) <= Token
      /\ Epoch(backup'.lease.gen) <= Token
  BY Types, Sizes DEF Inv, TypeOK, Core, CopiesExist, EpochsIssued, Copies, Leases, Token, Restore, history
<1>4. \A v \in Writers : Promoting(v)' =>
        Promoting(v) /\ claim'[v].token = claim[v].token /\ claim'[v].gen = claim[v].gen
  BY DEF Inv, TypeOK, Promoting, Restore, history
<1>5. Core'
  BY <1>1, <1>2, <1>3, <1>4, Frame DEF Inv
<1>6. Ran'
  BY DEF Inv, Ran, Restore, history
<1>7. RecordedLater'
  <2>1. \A v \in Writers : work[v].phase = "begun" => v[1] \in promoted
    BY DEF Inv, TypeOK, Core, HeldFromLease, Held, Gens
  <2>2. \A c \in promoted : lease'[c] = lease[c] /\ receipts'[c] = receipts[c]
    BY Types, Sizes DEF Inv, TypeOK, Core, CopiesExist, Restore, Copies
  <2> QED BY <2>1, <2>2 DEF Inv, RecordedLater, Restore, history
<1> QED BY <1>1, <1>5, <1>6, <1>7 DEF Inv

LEMMA LeaseLapsesInv ==
    ASSUME Inv, NEW c \in Copies, LeaseLapses(c)
    PROVE  Inv'
<1>1. TypeOK'
  <2>1. lease' = [lease EXCEPT ![c] = [lease[c] EXCEPT !.live = FALSE]]
    BY DEF LeaseLapses
  <2>2. lease' \in [Copies -> Leases]
    BY <2>1, Lapsed DEF Inv, TypeOK
  <2> QED BY <2>2 DEF Inv, TypeOK, LeaseLapses, history
<1>2. \A v \in Writers, g \in Gens : Held(g, v)' => Held(g, v)
  BY DEF Inv, TypeOK, Held, LeaseLapses, history
<1>3. /\ promoted' = promoted /\ copies <= copies' /\ Token' = Token
      /\ \A c \in promoted : lease'[c].gen = lease[c].gen /\ lease'[c].owner = lease[c].owner
      /\ \A c \in Copies : Epoch(lease'[c].gen) <= Token
      /\ Epoch(backup'.lease.gen) <= Token
  BY Types, Sizes DEF Inv, TypeOK, Core, CopiesExist, EpochsIssued, Copies, Leases, Token, LeaseLapses, history
<1>4. \A v \in Writers : Promoting(v)' =>
        Promoting(v) /\ claim'[v].token = claim[v].token /\ claim'[v].gen = claim[v].gen
  BY DEF Inv, TypeOK, Promoting, LeaseLapses, history
<1>5. Core'
  BY <1>1, <1>2, <1>3, <1>4, Frame DEF Inv
<1>6. Ran'
  BY DEF Inv, Ran, LeaseLapses, history
<1>7. RecordedLater'
  BY Types, Sizes DEF Inv, TypeOK, Core, HeldFromLease, LeaseHeldByOwner, Ran, RecordedLater, Held, Gens, LeaseLapses, history
<1> QED BY <1>1, <1>5, <1>6, <1>7 DEF Inv

LEMMA LockLapsesInv ==
    ASSUME Inv, NEW c \in Copies, LockLapses(c)
    PROVE  Inv'
<1>1. TypeOK'
  <2>1. lock' = [lock EXCEPT ![c] = [lock[c] EXCEPT !.live = FALSE]]
    BY DEF LockLapses
  <2>2. lock' \in [Copies -> [token : 0..MaxEpoch, live : BOOLEAN]]
    BY <2>1, Lapsed DEF Inv, TypeOK
  <2> QED BY <2>2 DEF Inv, TypeOK, LockLapses, history
<1>2. \A v \in Writers, g \in Gens : Held(g, v)' => Held(g, v)
  BY DEF Inv, TypeOK, Held, LockLapses, history
<1>3. /\ promoted' = promoted /\ copies <= copies' /\ Token' = Token
      /\ \A c \in promoted : lease'[c].gen = lease[c].gen /\ lease'[c].owner = lease[c].owner
      /\ \A c \in Copies : Epoch(lease'[c].gen) <= Token
      /\ Epoch(backup'.lease.gen) <= Token
  BY Types, Sizes DEF Inv, TypeOK, Core, CopiesExist, EpochsIssued, Copies, Leases, Token, LockLapses, history
<1>4. \A v \in Writers : Promoting(v)' =>
        Promoting(v) /\ claim'[v].token = claim[v].token /\ claim'[v].gen = claim[v].gen
  BY DEF Inv, TypeOK, Promoting, LockLapses, history
<1>5. Core'
  BY <1>1, <1>2, <1>3, <1>4, Frame DEF Inv
<1>6. Ran'
  BY DEF Inv, Ran, LockLapses, history
<1>7. RecordedLater'
  BY DEF Inv, RecordedLater, LockLapses, history
<1> QED BY <1>1, <1>5, <1>6, <1>7 DEF Inv

LEMMA CrashInv ==
    ASSUME Inv, NEW w \in Writers, Crash(w)
    PROVE  Inv'
<1>1. TypeOK'
  BY MaxGenType, Sizes DEF Inv, TypeOK, Copies, Writers, Leases, Gens, Crash, history, NoClaim, Idle
<1>2. \A v \in Writers, g \in Gens : Held(g, v)' => Held(g, v)
  BY DEF Inv, TypeOK, Held, Crash, history, NoClaim, Idle
<1>3. /\ promoted' = promoted /\ copies <= copies' /\ Token' = Token
      /\ \A c \in promoted : lease'[c].gen = lease[c].gen /\ lease'[c].owner = lease[c].owner
      /\ \A c \in Copies : Epoch(lease'[c].gen) <= Token
      /\ Epoch(backup'.lease.gen) <= Token
  BY Types, Sizes DEF Inv, TypeOK, Core, CopiesExist, EpochsIssued, Copies, Leases, Token, Crash, history, NoClaim, Idle
<1>4. \A v \in Writers : Promoting(v)' =>
        Promoting(v) /\ claim'[v].token = claim[v].token /\ claim'[v].gen = claim[v].gen
  BY DEF Inv, TypeOK, Promoting, Crash, history, NoClaim, Idle
<1>5. Core'
  BY <1>1, <1>2, <1>3, <1>4, Frame DEF Inv
<1>6. Ran'
  <2>1. \A v \in Writers : work'[v].phase = "done" => work[v].phase = "done" /\ work'[v].gen = work[v].gen
    BY DEF Inv, TypeOK, Crash, Idle
  <2> QED BY <2>1 DEF Inv, Ran, Crash, history
<1>7. RecordedLater'
  BY Types, Sizes DEF Inv, TypeOK, Core, HeldFromLease, LeaseHeldByOwner, Ran, RecordedLater, Held, Gens, Crash, history, NoClaim, Idle
<1> QED BY <1>1, <1>5, <1>6, <1>7 DEF Inv

LEMMA ConfirmInv ==
    ASSUME Inv, NEW w \in Writers, Confirm(w)
    PROVE  Inv'
<1>1. TypeOK'
  <2>1. \/ claim' = [claim EXCEPT ![w] = [phase |-> "confirmed", token |-> claim[w].token, gen |-> claim[w].gen]]
        \/ claim' = [claim EXCEPT ![w] = [phase |-> "none", token |-> 0, gen |-> 0]]
    BY DEF Inv, TypeOK, Confirm, NoClaim
  <2> QED BY <2>1, MaxGenType, Sizes DEF Inv, TypeOK, Confirm, Gens, history
<1>2. \A v \in Writers, g \in Gens : Held(g, v)' => Held(g, v)
  BY DEF Inv, TypeOK, Held, Confirm, history, NoClaim
<1>3. /\ promoted' = promoted /\ copies <= copies' /\ Token' = Token
      /\ \A c \in promoted : lease'[c].gen = lease[c].gen /\ lease'[c].owner = lease[c].owner
      /\ \A c \in Copies : Epoch(lease'[c].gen) <= Token
      /\ Epoch(backup'.lease.gen) <= Token
  BY Types, Sizes DEF Inv, TypeOK, Core, CopiesExist, EpochsIssued, Copies, Leases, Token, Confirm, history, NoClaim
<1>4. \A v \in Writers : Promoting(v)' =>
        Promoting(v) /\ claim'[v].token = claim[v].token /\ claim'[v].gen = claim[v].gen
  BY DEF Inv, TypeOK, Promoting, Confirm, history, NoClaim
<1>5. Core'
  BY <1>1, <1>2, <1>3, <1>4, Frame DEF Inv
<1>6. Ran'
  BY DEF Inv, Ran, Confirm, history, NoClaim
<1>7. RecordedLater'
  BY DEF Inv, RecordedLater, Confirm, history
<1> QED BY <1>1, <1>5, <1>6, <1>7 DEF Inv

LEMMA BeginInv ==
    ASSUME Inv, NEW w \in Writers, NEW s \in Steps, Begin(w, s)
    PROVE  Inv'
<1>1. TypeOK'
  BY MaxGenType, Sizes, SkipsRecorded DEF Inv, TypeOK, Copies, Writers, Leases, Gens, Begin, history, Idle
<1>2. \A v \in Writers, g \in Gens : Held(g, v)' => Held(g, v)
  BY SkipsRecorded DEF Inv, TypeOK, Held, Begin, history, Idle
<1>3. /\ promoted' = promoted /\ copies <= copies' /\ Token' = Token
      /\ \A c \in promoted : lease'[c].gen = lease[c].gen /\ lease'[c].owner = lease[c].owner
      /\ \A c \in Copies : Epoch(lease'[c].gen) <= Token
      /\ Epoch(backup'.lease.gen) <= Token
  BY Types, Sizes DEF Inv, TypeOK, Core, CopiesExist, EpochsIssued, Copies, Leases, Token, Begin, history, Idle
<1>4. \A v \in Writers : Promoting(v)' =>
        Promoting(v) /\ claim'[v].token = claim[v].token /\ claim'[v].gen = claim[v].gen
  BY SkipsRecorded DEF Inv, TypeOK, Promoting, Begin, history, Idle
<1>5. Core'
  BY <1>1, <1>2, <1>3, <1>4, Frame DEF Inv
<1>6. Ran'
  <2>1. \A v \in Writers : work'[v].phase = "done" => work[v].phase = "done" /\ work'[v].gen = work[v].gen
    BY DEF Inv, TypeOK, Begin, Idle
  <2> QED BY <2>1 DEF Inv, TypeOK, Ran, Begin, history
<1>7. RecordedLater'
  BY Types, Sizes, SkipsRecorded DEF Inv, TypeOK, Core, HeldFromLease, LeaseHeldByOwner, Ran, RecordedLater, Held, Gens, Begin, history, Idle
<1> QED BY <1>1, <1>5, <1>6, <1>7 DEF Inv

\* The runtime refused the effect, or it ran.
LEMMA EffectSteps ==
    ASSUME Inv, NEW w \in Writers, Effect(w)
    PROVE  /\ work[w].phase = "begun" /\ work[w].gen \in Gens /\ highest \in Gens
           /\ UNCHANGED <<copies, lease, receipts, promoted, backup, lock, claim, role>>
           /\ \/ /\ work' = [work EXCEPT ![w] = Idle]
                 /\ UNCHANGED <<highest, effects, replayed, receding>>
              \/ /\ work' = [work EXCEPT ![w] =
                       [phase |-> "done", step |-> work[w].step, gen |-> work[w].gen]]
                 /\ highest' \in Gens /\ highest' >= highest /\ highest' >= work[w].gen
                 /\ highest' = highest \/ highest' = work[w].gen
                 /\ effects' = effects \cup {<<work[w].gen, w>>}
                 /\ replayed' \subseteq Steps /\ receding' \in BOOLEAN
<1>1. work[w].phase = "begun" /\ work[w].gen \in Gens /\ highest \in Gens
      /\ UNCHANGED <<copies, lease, receipts, promoted, backup, lock, claim, role>>
  BY DEF Inv, TypeOK, Gens, Effect
<1>2. CASE RuntimeFence /\ work[w].gen < highest
  BY <1>1, <1>2 DEF Effect, history
<1>3. CASE ~(RuntimeFence /\ work[w].gen < highest)
  <2>1. work' = [work EXCEPT ![w] =
                   [phase |-> "done", step |-> work[w].step, gen |-> work[w].gen]]
    BY <1>3 DEF Inv, TypeOK, Effect
  <2>2. /\ highest' \in Gens /\ highest' >= highest /\ highest' >= work[w].gen
        /\ highest' = highest \/ highest' = work[w].gen
        /\ effects' = effects \cup {<<work[w].gen, w>>}
    BY <1>1, <1>3, MaxGenType DEF Effect, Max, Gens
  <2>3. work[w].step \in Steps \cup {"none"} /\ receipts[w[1]] \subseteq Steps
    BY DEF Inv, TypeOK, Writers
  <2>4. replayed' \subseteq Steps /\ receding' \in BOOLEAN
    <3>1. replayed \subseteq Steps /\ receding \in BOOLEAN
      BY DEF Inv, TypeOK
    <3>2. replayed' = (IF work[w].step \in receipts[w[1]] THEN replayed \cup {work[w].step} ELSE replayed)
          /\ receding' = (receding \/ work[w].gen < highest)
      BY <1>3 DEF Effect
    <3> QED BY <2>3, <3>1, <3>2
  <2> QED BY <1>1, <2>1, <2>2, <2>4
<1> QED BY <1>1, <1>2, <1>3

LEMMA EffectInv ==
    ASSUME Inv, NEW w \in Writers, Effect(w)
    PROVE  Inv'
<1> DEFINE g == work[w].gen
<1>1. /\ work[w].phase = "begun" /\ g \in Gens /\ g \in Nat /\ highest \in Gens /\ highest \in Nat
      /\ work[w].step \in Steps \cup {"none"}
      /\ UNCHANGED <<copies, lease, receipts, promoted, backup, lock, claim, role>>
  BY EffectSteps DEF Inv, TypeOK, Gens
<1>2. Token' = Token /\ \A v \in Writers : Promoting(v)' =>
        Promoting(v) /\ claim'[v].token = claim[v].token /\ claim'[v].gen = claim[v].gen
  BY <1>1 DEF Token, Promoting
<1>3. /\ copies <= copies' /\ promoted' = promoted
      /\ \A c \in promoted : lease'[c].gen = lease[c].gen /\ lease'[c].owner = lease[c].owner
      /\ \A c \in Copies : Epoch(lease'[c].gen) <= Token
      /\ Epoch(backup'.lease.gen) <= Token
  BY <1>1, Types DEF Inv, Core, EpochsIssued
<1>4. work \in [Writers -> [phase : {"idle", "begun", "done"},
                            step : Steps \cup {"none"}, gen : Gens]]
  BY DEF Inv, TypeOK, Gens
<1>5. CASE /\ work' = [work EXCEPT ![w] = Idle]
           /\ UNCHANGED <<highest, effects, replayed, receding>>
  <2>1. work'[w].phase = "idle" /\ \A v \in Writers : v # w => work'[v] = work[v]
    BY <1>4, <1>5 DEF Idle
  <2>2. work' \in [Writers -> [phase : {"idle", "begun", "done"},
                               step : Steps \cup {"none"}, gen : Gens]]
    BY <1>4, <1>5, MaxGenType DEF Idle
  <2>3. TypeOK'
    BY <1>1, <1>5, <2>2 DEF Inv, TypeOK, Gens
  <2>4. \A v \in Writers, h \in Gens : Held(h, v)' => Held(h, v)
    BY <1>1, <1>5, <2>1 DEF Held
  <2>5. Core'
    BY <1>2, <1>3, <2>3, <2>4, Frame DEF Inv
  <2>6. Ran' /\ RecordedLater'
    BY <1>1, <1>5, <2>1 DEF Inv, Ran, RecordedLater
  <2> QED BY <2>3, <2>5, <2>6 DEF Inv
<1>6. CASE /\ work' = [work EXCEPT ![w] = [phase |-> "done", step |-> work[w].step, gen |-> g]]
           /\ highest' \in Gens /\ highest' >= highest /\ highest' >= g
           /\ highest' = highest \/ highest' = g
           /\ effects' = effects \cup {<<g, w>>}
           /\ replayed' \subseteq Steps /\ receding' \in BOOLEAN
  <2>1. /\ work'[w].phase = "done" /\ work'[w].gen = g
        /\ \A v \in Writers : v # w => work'[v] = work[v]
    BY <1>4, <1>6
  <2>2. work' \in [Writers -> [phase : {"idle", "begun", "done"},
                               step : Steps \cup {"none"}, gen : Gens]]
    BY <1>1, <1>4, <1>6
  <2>3. effects' \subseteq Gens \X Writers
    BY <1>1, <1>6 DEF Inv, TypeOK, Gens
  <2>4. TypeOK'
    BY <1>1, <1>6, <2>2, <2>3 DEF Inv, TypeOK, Gens
  <2>5. \A v \in Writers, h \in Gens : Held(h, v)' => Held(h, v)
    BY <1>1, <1>6, <2>1 DEF Held
  <2>6. Core'
    BY <1>2, <1>3, <2>4, <2>5, Frame DEF Inv
  <2>7. highest' \in Nat /\ \A v \in Writers : work[v].gen \in Nat
    BY <1>4, <1>6 DEF Gens
  <2>8. Ran'
    <3>1. \A v \in Writers : work'[v].phase = "done" => work'[v].gen <= highest'
      BY <1>1, <1>6, <2>1, <2>7 DEF Inv, Ran
    <3>2. highest' = 0 \/ \E v \in Writers : <<highest', v>> \in effects'
      BY <1>6 DEF Inv, Ran
    <3> QED BY <3>1, <3>2 DEF Ran
  <2>9. RecordedLater'
    BY <1>1, <1>6, <2>1, <2>7 DEF Inv, RecordedLater
  <2> QED BY <2>4, <2>6, <2>8, <2>9 DEF Inv
<1> QED BY <1>5, <1>6, EffectSteps

LEMMA ReceiptInv ==
    ASSUME Inv, StepNamed, NEW w \in Writers, Receipt(w)
    PROVE  Inv'
<1>1. TypeOK'
  <2>1. receipts' \in [Copies -> SUBSET Steps]
    <3>1. receipts[w[1]] \subseteq Steps /\ work[w].step \in Steps \cup {"none"} /\ w[1] \in Copies
      BY DEF Inv, TypeOK, Writers
    <3>2. work[w].step \in Steps
      BY DEF Receipt, StepNamed
    <3>3. receipts[w[1]] \cup {work[w].step} \in SUBSET Steps
      BY <3>1, <3>2
    <3>4. receipts \in [Copies -> SUBSET Steps]
      BY DEF Inv, TypeOK
    <3>5. CASE receipts' = receipts
      BY <3>4, <3>5
    <3>6. CASE receipts' = [receipts EXCEPT ![w[1]] = receipts[w[1]] \cup {work[w].step}]
      BY <3>3, <3>4, <3>6
    <3> QED BY <3>5, <3>6 DEF Receipt
  <2>2. work' \in [Writers -> [phase : {"idle", "begun", "done"},
                               step : Steps \cup {"none"}, gen : 0..MaxGen]]
    BY MaxGenType DEF Inv, TypeOK, Receipt, Idle, Gens
  <2> QED BY <2>1, <2>2 DEF Inv, TypeOK, Receipt, history
<1>2. \A v \in Writers, g \in Gens : Held(g, v)' => Held(g, v)
  BY DEF Inv, TypeOK, Held, Receipt, history, Idle
<1>3. /\ promoted' = promoted /\ copies <= copies' /\ Token' = Token
      /\ \A c \in promoted : lease'[c].gen = lease[c].gen /\ lease'[c].owner = lease[c].owner
      /\ \A c \in Copies : Epoch(lease'[c].gen) <= Token
      /\ Epoch(backup'.lease.gen) <= Token
  BY Types, Sizes DEF Inv, TypeOK, Core, CopiesExist, EpochsIssued, Copies, Leases, Token, Receipt, history, Idle
<1>4. \A v \in Writers : Promoting(v)' =>
        Promoting(v) /\ claim'[v].token = claim[v].token /\ claim'[v].gen = claim[v].gen
  BY DEF Inv, TypeOK, Promoting, Receipt, history, Idle
<1>5. Core'
  BY <1>1, <1>2, <1>3, <1>4, Frame DEF Inv
<1>6. Ran'
  <2>1. \A v \in Writers : work'[v].phase = "done" => work[v].phase = "done" /\ work'[v].gen = work[v].gen
    BY DEF Inv, TypeOK, Receipt, Idle
  <2> QED BY <2>1 DEF Inv, Ran, Receipt, history
<1>7. RecordedLater'
  <2> SUFFICES ASSUME NEW v \in Writers, work'[v].phase = "begun", work'[v].step \in receipts'[v[1]]
               PROVE  work'[v].gen < lease'[v[1]].gen /\ work'[v].gen < highest'
    BY DEF RecordedLater
  <2>1. v # w /\ work'[v] = work[v] /\ lease' = lease /\ highest' = highest /\ work[w].phase = "done"
    BY DEF Inv, TypeOK, Receipt, Idle, history
  <2>2. CASE work[v].step \in receipts[v[1]]
    BY <2>1, <2>2 DEF Inv, RecordedLater
  <2>3. CASE work[v].step \notin receipts[v[1]]
    <3>1. v[1] = w[1] /\ lease[w[1]].owner = w[2] /\ lease[w[1]].gen = work[w].gen
      BY <2>1, <2>3 DEF Inv, TypeOK, Receipt
    <3>2. work[v].gen \in Gens /\ work[w].gen \in Gens /\ highest \in Gens
      BY DEF Inv, TypeOK, Gens
    <3>3. Held(work[v].gen, v)
      BY <2>1 DEF Held
    <3>4. work[v].gen <= lease[w[1]].gen
      BY <3>1, <3>2, <3>3 DEF Inv, Core, HeldFromLease
    <3>5. work[v].gen # lease[w[1]].gen
      BY <2>1, <3>1, <3>2, <3>3, Types DEF Inv, Core, LeaseHeldByOwner
    <3>6. work[w].gen <= highest
      BY <2>1 DEF Inv, Ran
    <3> QED BY <2>1, <3>1, <3>2, <3>4, <3>5, <3>6 DEF Gens
  <2> QED BY <2>2, <2>3
<1> QED BY <1>1, <1>5, <1>6, <1>7 DEF Inv

LEMMA AcquireInv ==
    ASSUME Inv, NEW w \in Writers, Acquire(w)
    PROVE  Inv'
<1> DEFINE c == w[1]
<1>1. /\ c \in Copies /\ w[2] \in Holders /\ c \in promoted /\ c <= copies
      /\ lease[c].gen \in Gens /\ lease[c].gen \in Nat
  BY Types, WritesOncePromoted DEF Inv, Acquire, Exists, Gens
<1>2. PICK g \in Gens :
        /\ lease' = [lease EXCEPT ![c] = [owner |-> w[2], gen |-> g, live |-> TRUE]]
        /\ role' = [role EXCEPT ![w] = g]
        /\ Epoch(g) = Epoch(lease[c].gen)
        /\ \/ g = lease[c].gen /\ lease[c].owner = w[2]
           \/ g = lease[c].gen + 1
  <2>1. CASE lease[c].live /\ lease[c].owner = w[2] /\ Lead(w, lease[c].gen)
    <3>1. lease[c].gen \in Gens
      BY <1>1
    <3> WITNESS lease[c].gen \in Gens
    <3> QED BY <1>1, <2>1 DEF Lead
  <2>2. CASE (lease[c].gen + 1) % Shift # 0 /\ Lead(w, lease[c].gen + 1)
    <3>1. Epoch(lease[c].gen + 1) = Epoch(lease[c].gen)
      BY <1>1, <2>2, EpochKept
    <3>2. Epoch(lease[c].gen) <= Token /\ Token <= MaxEpoch /\ Token \in Nat
      BY <1>1, Types, Sizes DEF Inv, Core, EpochsIssued
    <3>3. lease[c].gen + 1 \in Gens
      BY <1>1, <3>1, <3>2, EpochBound, EpochDef, Sizes
    <3> WITNESS lease[c].gen + 1 \in Gens
    <3> QED BY <2>2, <3>1, <3>3 DEF Lead
  <2> QED BY <2>1, <2>2 DEF Acquire
<1>3. UNCHANGED <<copies, receipts, promoted, backup, lock, claim, work, highest, history>>
  BY DEF Acquire
<1>4. TypeOK'
  BY <1>1, <1>2, <1>3 DEF Inv, TypeOK, Leases, Gens, history
<1>5. lease[c].gen <= g /\ g \in Nat
  BY <1>1, <1>2 DEF Gens
<1>6. \A v \in Writers : Held(g, v) => v = w
  <2> SUFFICES ASSUME NEW v \in Writers, Held(g, v) PROVE v = w
    OBVIOUS
  <2>1. v[1] = c
    BY <1>1, <1>2 DEF Inv, Core, EpochsApart
  <2>2. g <= lease[c].gen
    BY <2>1 DEF Inv, Core, HeldFromLease
  <2>3. g = lease[c].gen /\ lease[c].owner = w[2]
    BY <1>1, <1>2, <1>5, <2>2
  <2>4. v[2] = w[2]
    BY <2>1, <2>3 DEF Inv, Core, LeaseHeldByOwner
  <2> QED BY <2>1, <2>4, Types DEF Inv
<1>7. \A v \in Writers, h \in Gens : Held(h, v)' => Held(h, v) \/ (v = w /\ h = g)
  BY <1>2, <1>3 DEF Inv, TypeOK, Held, history
<1>8. Core'
  <2>1. /\ copies' = copies /\ backup' = backup /\ Token' = Token
        /\ promoted' = promoted \cup {w[1]}
        /\ lease'[w[1]].gen = g /\ lease'[w[1]].owner = w[2]
        /\ \A d \in Copies : d # w[1] => lease'[d] = lease[d]
    BY <1>1, <1>2, <1>3 DEF Inv, TypeOK, Token
  <2>2. /\ Epoch(g) <= Token
        /\ \A d \in promoted : d # w[1] => Epoch(lease[d].gen) # Epoch(g)
        /\ \A v \in Writers, h \in Gens : Held(h, v) /\ v[1] # w[1] => Epoch(h) # Epoch(g)
    BY <1>1, <1>2 DEF Inv, Core, EpochsIssued, EpochsApart
  <2>3. \A v \in Writers : Promoting(v)' =>
          /\ Promoting(v) /\ claim'[v].token = claim[v].token /\ claim'[v].gen = claim[v].gen
          /\ claim[v].token # Epoch(g)
    BY <1>1, <1>2, <1>3 DEF Inv, Core, ClaimsFresh, Promoting
  <2> QED BY <1>1, <1>4, <1>5, <1>6, <1>7, <2>1, <2>2, <2>3, Leads DEF Inv
<1>9. Ran'
  BY <1>3 DEF Inv, Ran, history
<1>10. RecordedLater'
  <2>1. \A d \in Copies : lease'[d].gen \in Nat /\ lease[d].gen \in Nat /\ lease[d].gen <= lease'[d].gen
    BY <1>1, <1>2, <1>5, Types DEF Inv, TypeOK, Gens
  <2>2. \A v \in Writers : v[1] \in Copies /\ work[v].gen \in Nat
    BY Types DEF Inv, TypeOK
  <2> QED BY <1>3, <2>1, <2>2 DEF Inv, RecordedLater
<1> QED BY <1>4, <1>8, <1>9, <1>10 DEF Inv

LEMMA ClaimInv ==
    ASSUME Inv, NEW w \in Writers, Claim(w)
    PROVE  Inv'
<1> DEFINE c == w[1]
           t == Token + 1
<1>1. /\ c \in Copies /\ c <= copies /\ ~Promoting(w)
      /\ lease[c].gen \in Nat /\ Token \in Nat /\ t \in Nat /\ t <= MaxEpoch
      /\ lease[c].gen + 1 < (t + 1) * Shift
  BY Types, OneLock, Sizes DEF Inv, Claim, Exists, Gens, Dir, Token, Promoting, NoClaim
<1>2. PICK g \in Gens :
        /\ Epoch(g) = t
        /\ claim' = [claim EXCEPT ![w] = [phase |-> "claimed", token |-> t, gen |-> g]]
  <2> DEFINE n == Max(t * Shift, lease[c].gen + 1)
  <2>1. n \in Nat /\ Epoch(n) = t
    BY <1>1, EpochStart
  <2>2. n \in Gens
    BY <1>1, <2>1, EpochBound
  <2>3. claim' = [claim EXCEPT ![w] = [phase |-> "claimed", token |-> t, gen |-> n]]
    BY OneLock, StartsAtEpoch DEF Claim, Dir, Token
  <2> WITNESS n \in Gens
  <2> QED BY <2>1, <2>2, <2>3
<1>3. /\ lock' = [lock EXCEPT ![1] = [token |-> t, live |-> TRUE]]
      /\ UNCHANGED <<copies, lease, receipts, promoted, backup, role, work, highest, history>>
  BY OneLock DEF Claim, Dir, Token
<1>4. TypeOK'
  BY <1>1, <1>2, <1>3, Sizes DEF Inv, TypeOK, Gens, Copies, history
<1>5. Token' = t
  BY <1>3, Sizes DEF Inv, TypeOK, Token, Copies
<1>6. /\ \A d \in Copies : Epoch(lease[d].gen) \in Nat /\ Epoch(lease[d].gen) <= Token
      /\ Epoch(backup.lease.gen) \in Nat /\ Epoch(backup.lease.gen) <= Token
  BY Types, EpochDef DEF Inv, Core, EpochsIssued, Gens
<1>7. \A v \in Writers, h \in Gens : Held(h, v) => Epoch(h) \in Nat /\ Epoch(h) <= Token
  <2> SUFFICES ASSUME NEW v \in Writers, NEW h \in Gens, Held(h, v)
               PROVE  Epoch(h) \in Nat /\ Epoch(h) <= Token
    OBVIOUS
  <2>1. v[1] \in Copies /\ h <= lease[v[1]].gen /\ h \in Nat /\ lease[v[1]].gen \in Nat
    BY Types DEF Inv, Core, HeldFromLease, Gens
  <2>2. Epoch(h) <= Epoch(lease[v[1]].gen) /\ Epoch(h) \in Nat
    BY <2>1, EpochGrows, EpochDef
  <2> QED BY <1>1, <1>6, <2>1, <2>2
<1>8. \A v \in Writers, h \in Gens : Held(h, v)' <=> Held(h, v)
  BY <1>3 DEF Held, history
<1>9. \A v \in Writers : v # w => claim'[v] = claim[v]
  BY <1>2 DEF Inv, TypeOK
<1>10. claim'[w].token = t /\ claim'[w].gen = g
  BY <1>2 DEF Inv, TypeOK
<1>11. CopiesExist'
  BY <1>1, <1>3, <1>9 DEF Inv, Core, CopiesExist, Promoting
<1>12. HeldFromLease' /\ LeaseHeldByOwner' /\ EpochsApart' /\ HeldOnce'
  BY <1>3, <1>8 DEF Inv, Core, HeldFromLease, LeaseHeldByOwner, EpochsApart, HeldOnce
<1>13. EpochsIssued'
  BY <1>1, <1>3, <1>5, <1>6 DEF EpochsIssued
<1>14. ClaimsFresh'
  <2>1. \A v \in Writers : claim[v].token \in Nat
    BY Types DEF Inv
  <2>2. \A d \in promoted : d \in Copies
    BY DEF Inv, TypeOK
  <2>3. \A v \in Writers : Promoting(v)' /\ v # w => Promoting(v)
    BY <1>9 DEF Promoting
  <2>4. ASSUME NEW v \in Writers, v # w, Promoting(v)
        PROVE  /\ claim[v].token <= Token /\ claim[v].token # t
               /\ Epoch(claim[v].gen) = claim[v].token
               /\ \A d \in promoted : Epoch(lease[d].gen) # claim[v].token
               /\ \A u \in Writers, h \in Gens : Held(h, u) => Epoch(h) # claim[v].token
               /\ \A u \in Writers : u # v /\ Promoting(u) => claim[u].token # claim[v].token
    BY <1>1, <2>1, <2>4 DEF Inv, Core, ClaimsFresh
  <2>5. \A d \in promoted : Epoch(lease[d].gen) # t
    BY <1>1, <1>6, <2>2
  <2>6. \A u \in Writers, h \in Gens : Held(h, u) => Epoch(h) # t
    BY <1>1, <1>7
  <2>7. ASSUME NEW v \in Writers, Promoting(v)'
        PROVE  /\ claim'[v].token <= Token'
               /\ Epoch(claim'[v].gen) = claim'[v].token
               /\ \A d \in promoted' : Epoch(lease'[d].gen) # claim'[v].token
               /\ \A u \in Writers, h \in Gens : Held(h, u)' => Epoch(h) # claim'[v].token
               /\ \A u \in Writers : u # v /\ Promoting(u)' => claim'[u].token # claim'[v].token
    <3>1. CASE v = w
      <4>1. claim'[v].token = t /\ Epoch(claim'[v].gen) = t /\ Token' = t
        BY <1>2, <1>5, <1>10, <3>1
      <4>2. \A d \in promoted' : Epoch(lease'[d].gen) # t
        BY <1>3, <2>5
      <4>3. \A u \in Writers, h \in Gens : Held(h, u)' => Epoch(h) # t
        BY <1>8, <2>6
      <4>4. \A u \in Writers : u # v /\ Promoting(u)' => claim'[u].token # t
        BY <1>9, <2>3, <2>4, <3>1
      <4> QED BY <1>1, <4>1, <4>2, <4>3, <4>4
    <3>2. CASE v # w
      <4>1. claim'[v] = claim[v] /\ Promoting(v) /\ claim[v].token \in Nat
        BY <1>9, <2>1, <2>3, <2>7, <3>2
      <4>2. claim[v].token <= Token' /\ claim[v].token # t
        BY <1>1, <1>5, <2>4, <3>2, <4>1
      <4>3. \A d \in promoted' : Epoch(lease'[d].gen) # claim[v].token
        BY <1>3, <2>4, <3>2, <4>1
      <4>4. \A u \in Writers, h \in Gens : Held(h, u)' => Epoch(h) # claim[v].token
        BY <1>8, <2>4, <3>2, <4>1
      <4>5. \A u \in Writers : u # v /\ Promoting(u)' => claim'[u].token # claim[v].token
        <5> SUFFICES ASSUME NEW u \in Writers, u # v, Promoting(u)'
                     PROVE  claim'[u].token # claim[v].token
          OBVIOUS
        <5>1. CASE u = w
          BY <1>10, <4>2, <5>1
        <5>2. CASE u # w
          BY <1>9, <2>3, <2>4, <3>2, <4>1, <5>2
        <5> QED BY <5>1, <5>2
      <4>6. Epoch(claim[v].gen) = claim[v].token
        BY <2>4, <3>2, <4>1
      <4> QED BY <4>1, <4>2, <4>3, <4>4, <4>5, <4>6
    <3> QED BY <3>1, <3>2
  <2> QED BY <2>7 DEF ClaimsFresh
<1>15. Ran' /\ RecordedLater'
  BY <1>3 DEF Inv, Ran, RecordedLater, history
<1> QED BY <1>4, <1>11, <1>12, <1>13, <1>14, <1>15 DEF Inv, Core

LEMMA CommitInv ==
    ASSUME Inv, NEW w \in Writers, Commit(w)
    PROVE  Inv'
<1> DEFINE c == w[1]
           g == claim[w].gen
<1>0. Promoting(w)
  BY DEF Commit, Promoting
<1>1. /\ Promoting(w) /\ c \in Copies /\ c <= copies /\ w[2] \in Holders
      /\ g \in Gens /\ g \in Nat /\ lease[c].gen \in Nat
  BY <1>0, Types DEF Inv, Core, CopiesExist, Gens
<1>2. /\ claim' = [claim EXCEPT ![w] = [phase |-> "none", token |-> 0, gen |-> 0]]
      /\ lock' = lock \/ lock' = [lock EXCEPT ![1] = [lock[1] EXCEPT !.live = FALSE]]
      /\ UNCHANGED <<copies, receipts, backup, work, highest, history>>
  BY OneLock DEF Commit, NoClaim, Dir
<1>b. /\ 1 \in Copies /\ lock \in [Copies -> [token : 0..MaxEpoch, live : BOOLEAN]]
  BY Sizes DEF Inv, TypeOK, Copies
<1>3. Token' = Token
  BY <1>2, <1>b DEF Token
<1>4. \A v \in Writers : Promoting(v)' =>
        /\ v # w /\ Promoting(v)
        /\ claim'[v].token = claim[v].token /\ claim'[v].gen = claim[v].gen
  BY <1>2 DEF Inv, TypeOK, Promoting
<1>a. /\ claim' \in [Writers -> [phase : {"none", "claimed", "confirmed"},
                                 token : 0..MaxEpoch, gen : 0..MaxGen]]
      /\ lock' \in [Copies -> [token : 0..MaxEpoch, live : BOOLEAN]]
  <2>1. 0 \in 0..MaxEpoch /\ 0 \in 0..MaxGen
    BY MaxGenType, Sizes DEF Gens
  <2>3. claim' \in [Writers -> [phase : {"none", "claimed", "confirmed"},
                                token : 0..MaxEpoch, gen : 0..MaxGen]]
    BY <1>2, <2>1 DEF Inv, TypeOK
  <2>4. lock' \in [Copies -> [token : 0..MaxEpoch, live : BOOLEAN]]
    BY <1>2, <1>b, Lapsed
  <2> QED BY <2>3, <2>4
<1>5. CASE UNCHANGED <<lease, role, promoted>>
  <2>1. TypeOK'
    BY <1>2, <1>5, <1>a DEF Inv, TypeOK, history
  <2>2. \A v \in Writers, h \in Gens : Held(h, v)' => Held(h, v)
    BY <1>2, <1>5 DEF Held, history
  <2>3. Core'
    BY <1>2, <1>3, <1>4, <1>5, <2>1, <2>2, Types, Frame DEF Inv, Core, EpochsIssued
  <2>4. Ran' /\ RecordedLater'
    BY <1>2, <1>5 DEF Inv, Ran, RecordedLater, history
  <2> QED BY <2>1, <2>3, <2>4 DEF Inv
<1>6. CASE /\ g > lease[c].gen
           /\ lease' = [lease EXCEPT ![c] = [owner |-> w[2], gen |-> g, live |-> TRUE]]
           /\ role' = [role EXCEPT ![w] = g]
           /\ promoted' = promoted \cup {c}
  <2>1. TypeOK'
    <3>1. lease' \in [Copies -> Leases]
      BY <1>1, <1>6 DEF Inv, TypeOK, Leases, Gens
    <3>2. role' \in [Writers -> 0..MaxGen] /\ promoted' \subseteq Copies
      BY <1>1, <1>6 DEF Inv, TypeOK, Gens
    <3> QED BY <1>2, <1>a, <3>1, <3>2 DEF Inv, TypeOK, history
  <2>2. /\ Epoch(g) = claim[w].token /\ claim[w].token <= Token
        /\ \A d \in promoted : Epoch(lease[d].gen) # Epoch(g)
        /\ \A v \in Writers, h \in Gens : Held(h, v) => Epoch(h) # Epoch(g)
        /\ \A v \in Writers : v # w /\ Promoting(v) => claim[v].token # Epoch(g)
    BY <1>1 DEF Inv, Core, ClaimsFresh
  <2>3. \A v \in Writers, h \in Gens : Held(h, v)' => Held(h, v) \/ (v = w /\ h = g)
    BY <1>2, <1>6 DEF Inv, TypeOK, Held, history
  <2>4. /\ lease'[w[1]].gen = g /\ lease'[w[1]].owner = w[2]
        /\ \A d \in Copies : d # w[1] => lease'[d] = lease[d]
    BY <1>1, <1>6 DEF Inv, TypeOK
  <2>5. Core'
    BY <1>1, <1>2, <1>3, <1>4, <1>6, <2>1, <2>2, <2>3, <2>4, Leads DEF Inv
  <2>6. Ran'
    BY <1>2 DEF Inv, Ran, history
  <2>7. RecordedLater'
    <3>1. \A d \in Copies : lease'[d].gen \in Nat /\ lease[d].gen \in Nat /\ lease[d].gen <= lease'[d].gen
      BY <1>1, <1>6, Types DEF Inv, TypeOK, Gens
    <3>2. \A v \in Writers : v[1] \in Copies /\ work[v].gen \in Nat
      BY Types DEF Inv, TypeOK
    <3> QED BY <1>2, <3>1, <3>2 DEF Inv, RecordedLater
  <2> QED BY <2>1, <2>5, <2>6, <2>7 DEF Inv
<1> QED BY <1>5, <1>6 DEF Commit, Lead

-----------------------------------------------------------------------------
(* Safety.                                                                 *)

LEMMA InitInv == Init => Inv
<1> SUFFICES ASSUME Init PROVE Inv
  OBVIOUS
<1>1. TypeOK
  <2>1. 0 \in 0..MaxGen /\ 0 \in 0..MaxEpoch /\ 1 \in Copies
    BY MaxGenType, Sizes DEF Gens, Copies
  <2>2. NoLease \in Leases
    BY <2>1 DEF NoLease, Leases
  <2>3. NoClaim \in [phase : {"none", "claimed", "confirmed"}, token : 0..MaxEpoch, gen : 0..MaxGen]
    BY <2>1 DEF NoClaim
  <2>4. Idle \in [phase : {"idle", "begun", "done"}, step : Steps \cup {"none"}, gen : 0..MaxGen]
    BY <2>1 DEF Idle
  <2> QED BY <2>1, <2>2, <2>3, <2>4 DEF Init, TypeOK
<1>2. \A w \in Writers, g \in Gens : ~Held(g, w)
  BY DEF Init, Held, Idle
<1>3. \A w \in Writers : ~Promoting(w)
  BY DEF Init, Promoting, NoClaim
<1>4. Epoch(0) = 0
  BY Sizes, EpochIs
<1>5. Core
  <2>1. promoted = {1} /\ copies = 1 /\ backup.lease.gen = 0 /\ Token = 0
        /\ \A c \in Copies : lease[c].gen = 0
    BY Sizes DEF Init, NoLease, Token, Copies
  <2>2. CopiesExist /\ ClaimsFresh
    BY <1>3, <2>1 DEF CopiesExist, ClaimsFresh
  <2>3. HeldFromLease /\ HeldOnce
    BY <1>2 DEF HeldFromLease, HeldOnce
  <2>4. LeaseHeldByOwner
    BY <1>2 DEF LeaseHeldByOwner
  <2>5. EpochsApart
    BY <1>2, <2>1 DEF EpochsApart
  <2>6. EpochsIssued
    BY <1>4, <2>1 DEF EpochsIssued
  <2> QED BY <2>2, <2>3, <2>4, <2>5, <2>6 DEF Core
<1>6. Ran /\ RecordedLater
  BY DEF Init, Ran, RecordedLater, Idle
<1> QED BY <1>1, <1>5, <1>6 DEF Inv

LEMMA NextNamed == TypeOK /\ StepNamed /\ [Next]_vars => StepNamed'
<1> SUFFICES ASSUME TypeOK, StepNamed, [Next]_vars PROVE StepNamed'
  OBVIOUS
<1>1. CASE UNCHANGED work
  BY <1>1 DEF StepNamed
<1>2. ASSUME NEW w \in Writers,
             \/ work' = [work EXCEPT ![w] = Idle]
             \/ work' = [work EXCEPT ![w].phase = "done"] /\ work[w].phase = "begun"
             \/ \E s \in Steps : work' = [work EXCEPT ![w] = [phase |-> "begun", step |-> s, gen |-> role[w]]]
      PROVE  StepNamed'
  <2>1. work \in [Writers -> [phase : {"idle", "begun", "done"},
                              step : Steps \cup {"none"}, gen : 0..MaxGen]]
    BY DEF TypeOK
  <2>2. \A v \in Writers : v # w => work'[v] = work[v]
    BY <1>2, <2>1
  <2>3. work'[w].phase # "idle" => work'[w].step \in Steps
    <3>1. CASE work' = [work EXCEPT ![w] = Idle]
      BY <2>1, <3>1 DEF Idle
    <3>2. CASE work' = [work EXCEPT ![w].phase = "done"] /\ work[w].phase = "begun"
      BY <2>1, <3>2 DEF StepNamed
    <3>3. CASE \E s \in Steps : work' = [work EXCEPT ![w] = [phase |-> "begun", step |-> s, gen |-> role[w]]]
      BY <2>1, <3>3
    <3> QED BY <1>2, <3>1, <3>2, <3>3
  <2> QED BY <2>2, <2>3 DEF StepNamed
<1>3. ASSUME NEW w \in Writers, Crash(w) \/ Effect(w) \/ Receipt(w) \/ \E s \in Steps : Begin(w, s)
      PROVE  StepNamed'
  BY <1>2, <1>3 DEF Crash, Effect, Receipt, Begin
<1> QED BY <1>1, <1>3 DEF Next, vars, Restore, Ship, LeaseLapses, LockLapses, Acquire, Claim,
    Confirm, Commit

LEMMA InitNamed == Init => StepNamed
BY DEF Init, StepNamed, Idle

LEMMA NextInv == Inv /\ StepNamed /\ [Next]_vars => (Inv /\ StepNamed)'
<1> SUFFICES ASSUME Inv, StepNamed, [Next]_vars PROVE Inv'
  BY NextNamed DEF Inv
<1>1. CASE UNCHANGED vars
  <2>1. \A w \in Writers, g \in Gens : Held(g, w)' <=> Held(g, w)
    BY <1>1 DEF vars, Held
  <2>2. TypeOK' /\ Ran' /\ RecordedLater'
    <3>1. TypeOK'
      BY <1>1 DEF Inv, vars, TypeOK
    <3>2. Ran' /\ RecordedLater'
      BY <1>1 DEF Inv, vars, Ran, RecordedLater
    <3> QED BY <3>1, <3>2
  <2>3. CopiesExist' /\ EpochsIssued'
    BY <1>1 DEF Inv, vars, Core, CopiesExist, EpochsIssued, Promoting, Token
  <2>4. HeldFromLease' /\ LeaseHeldByOwner' /\ EpochsApart' /\ HeldOnce'
    BY <1>1, <2>1 DEF Inv, vars, Core, HeldFromLease, LeaseHeldByOwner, EpochsApart, HeldOnce
  <2>5. ClaimsFresh'
    BY <1>1, <2>1 DEF Inv, vars, Core, ClaimsFresh, Promoting, Token
  <2> QED BY <2>2, <2>3, <2>4, <2>5 DEF Inv, Core
<1>2. CASE Next
  BY <1>2, RestoreInv, ShipInv, LeaseLapsesInv, LockLapsesInv, CrashInv, AcquireInv,
    ClaimInv, ConfirmInv, CommitInv, EffectInv, ReceiptInv, BeginInv DEF Next
<1> QED BY <1>1, <1>2

LEMMA OneWriter == Inv => OneWriterPerGeneration
<1> SUFFICES ASSUME Inv, NEW a \in effects, NEW b \in effects, a[1] = b[1]
             PROVE  a[2] = b[2]
  BY DEF OneWriterPerGeneration
<1>1. /\ a[1] \in Gens /\ a[2] \in Writers /\ a = <<a[1], a[2]>>
      /\ b[1] \in Gens /\ b[2] \in Writers /\ b = <<b[1], b[2]>>
  BY DEF Inv, TypeOK, Gens
<1>2. Held(a[1], a[2]) /\ Held(b[1], b[2])
  BY <1>1 DEF Held
<1> QED BY <1>1, <1>2 DEF Inv, Core, HeldOnce

\* What refuses a writer that a later one has overtaken: the runtime, or a
\* check of the lease and the lock folder that nothing can come after.
Fenced == RuntimeFence \/ (FolderCheck /\ ~Stall)

LEMMA NextFenced ==
    ASSUME Fenced, Inv, NoReceiptReplay, NoStaleEffect, [Next]_vars
    PROVE  NoReceiptReplay' /\ NoStaleEffect'
<1>1. ASSUME NEW w \in Writers, Effect(w)
      PROVE  NoReceiptReplay' /\ NoStaleEffect'
  <2> DEFINE g == work[w].gen
             c == w[1]
  <2>1. /\ work[w].phase = "begun" /\ g \in Gens /\ g \in Nat /\ highest \in Gens /\ highest \in Nat
        /\ c \in Copies /\ lease[c].gen \in Nat
    BY <1>1, EffectSteps, Types DEF Inv, Gens
  <2>2. CASE RuntimeFence /\ g < highest
    BY <1>1, <2>2 DEF Effect, history, NoReceiptReplay, NoStaleEffect
  <2>3. CASE ~(RuntimeFence /\ g < highest)
    <3>1. ~(g < highest)
      <4>1. CASE RuntimeFence
        BY <2>3, <4>1
      <4>2. CASE ~RuntimeFence
        <5>1. lease[c].gen = g /\ Epoch(g) = Token
          BY <1>1, <4>2, OneLock DEF Fenced, Effect, Checked, Dir, Token, Epoch
        <5>2. c \in promoted
          BY <2>1 DEF Inv, Core, HeldFromLease, Held
        <5>3. ASSUME g < highest PROVE FALSE
          <6>1. PICK v \in Writers : Held(highest, v)
            BY <2>1, <5>3 DEF Inv, Ran, Held
          <6>2. /\ v[1] \in Copies /\ highest <= lease[v[1]].gen /\ lease[v[1]].gen \in Nat
            BY <2>1, <6>1, Types DEF Inv, Core, HeldFromLease, Gens
          <6>3. v[1] # c
            BY <2>1, <5>1, <5>3, <6>2
          <6>4. Epoch(highest) # Epoch(g)
            BY <2>1, <5>1, <5>2, <6>1, <6>3 DEF Inv, Core, EpochsApart
          <6>5. Epoch(g) <= Epoch(highest) /\ Epoch(highest) <= Epoch(lease[v[1]].gen)
            BY <2>1, <5>3, <6>2, EpochGrows
          <6>6. Epoch(lease[v[1]].gen) <= Token
            BY <6>2 DEF Inv, Core, EpochsIssued
          <6>7. Epoch(g) \in Nat /\ Epoch(highest) \in Nat /\ Epoch(lease[v[1]].gen) \in Nat
            BY <2>1, <6>2, EpochDef
          <6> QED BY <5>1, <6>4, <6>5, <6>6, <6>7
        <5> QED BY <5>3
      <4> QED BY <4>1, <4>2
    <3>2. work[w].step \notin receipts[c]
      BY <2>1, <3>1 DEF Inv, RecordedLater
    <3> QED BY <1>1, <2>3, <3>1, <3>2 DEF Effect, NoReceiptReplay, NoStaleEffect
  <2> QED BY <2>2, <2>3
<1>2. CASE UNCHANGED history
  BY <1>2 DEF history, NoReceiptReplay, NoStaleEffect
<1>3. UNCHANGED history \/ \E w \in Writers : Effect(w)
  BY DEF Next, vars, history, Restore, Ship, LeaseLapses, LockLapses, Crash, Acquire, Claim,
    Confirm, Commit, Begin, Receipt
<1> QED BY <1>1, <1>2, <1>3

LEMMA InitFenced == Init => NoReceiptReplay /\ NoStaleEffect
BY DEF Init, NoReceiptReplay, NoStaleEffect

\* What applies do as built, whether or not a writer stalls: two writers never
\* execute under one generation. No fence is assumed.
THEOREM AsBuilt == Spec => [](TypeOK /\ OneWriterPerGeneration)
<1>1. Inv => TypeOK /\ OneWriterPerGeneration
  BY OneWriter DEF Inv
<1> QED BY InitInv, InitNamed, NextInv, <1>1, PTL DEF Spec

\* As built, if nothing comes between the check and the effect.
THEOREM AsBuiltNoStall ==
    ASSUME FolderCheck = TRUE, Stall = FALSE
    PROVE  Spec => [](NoReceiptReplay /\ NoStaleEffect)
<1>1. Fenced
  BY DEF Fenced
<1>2. Inv /\ (NoReceiptReplay /\ NoStaleEffect) /\ [Next]_vars => (NoReceiptReplay /\ NoStaleEffect)'
  BY <1>1, NextFenced
<1> QED BY InitInv, InitNamed, NextInv, InitFenced, <1>2, PTL DEF Spec

\* The documented protocol, whose runtime refuses an older generation.
THEOREM Safety ==
    ASSUME RuntimeFence = TRUE
    PROVE  Spec => [](OneWriterPerGeneration /\ NoReceiptReplay /\ NoStaleEffect)
<1>1. Fenced
  BY DEF Fenced
<1>2. Inv /\ (NoReceiptReplay /\ NoStaleEffect) /\ [Next]_vars => (NoReceiptReplay /\ NoStaleEffect)'
  BY <1>1, NextFenced
<1>3. Inv => OneWriterPerGeneration
  BY OneWriter
<1> QED BY InitInv, InitNamed, NextInv, InitFenced, <1>2, <1>3, PTL DEF Spec
=============================================================================

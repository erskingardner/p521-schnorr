------------------------------ MODULE Frost ------------------------------
EXTENDS Naturals, FiniteSets
(*
  One 2-of-3 signing attempt with an authenticated view of the roster.
  0 is missing, 1 and 2 are legacy, 3 is supported, 4 is unknown. The real
  preflight requires agreement. The negative control removes that guard.
*)
CONSTANT RequireAgreement
Participants == 1..3
Profiles == 0..4
VARIABLES roster, coordinator, profile, checked, state, attempts, result
vars == <<roster, coordinator, profile, checked, state, attempts, result>>

Init ==
    /\ roster \in {s \in SUBSET Participants : Cardinality(s) = 2}
    /\ coordinator \in Profiles
    /\ profile \in [roster -> Profiles]
    /\ checked \in SUBSET roster
    /\ state = [i \in roster |-> "idle"]
    /\ attempts = [i \in roster |-> 0]
    /\ result = "negotiating"

Agree == coordinator = 3 /\ (\A i \in roster : profile[i] = 3)
Start ==
    /\ result = "negotiating"
    /\ result' = IF RequireAgreement /\ ~Agree THEN "declined" ELSE "collecting"
    /\ UNCHANGED <<state, attempts>>

Commit(i) ==
    /\ result = "collecting"
    /\ state[i] = "idle"
    /\ state' = [state EXCEPT ![i] = "committed"]
    /\ UNCHANGED <<attempts, result>>

Sign(i) ==
    /\ result = "collecting"
    /\ \A j \in roster : state[j] # "idle"
    /\ state[i] = "committed"
    /\ attempts' = [attempts EXCEPT ![i] = @ + 1]
    /\ state' = [state EXCEPT ![i] = IF i \in checked THEN "checking" ELSE "sent"]
    /\ UNCHANGED result

Check(i) ==
    /\ state[i] = "checking"
    /\ state' = [state EXCEPT ![i] = "sent"]
    /\ UNCHANGED <<attempts, result>>

Finish ==
    /\ result = "collecting"
    /\ \A i \in roster : state[i] = "sent"
    /\ result' = IF Agree THEN "complete" ELSE "incompatible"
    /\ UNCHANGED <<attempts, state>>

Done == result \in {"complete", "declined", "incompatible"}
Next ==
    /\ UNCHANGED <<roster, coordinator, profile, checked>>
    /\ \/ Start
       \/ \E i \in roster : Commit(i) \/ Sign(i) \/ Check(i)
       \/ Finish
       \/ Done /\ UNCHANGED <<state, attempts, result>>

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Once == \A i \in roster : attempts[i] \in 0..1
Compatible == result # "incompatible"
CheckedCompatible == (coordinator = 3 /\ checked = roster /\ (\E p \in {1, 2} : {profile[i] : i \in roster} = {p, 3})) => Compatible
NoWaste == ~Agree => \A i \in roster : state[i] = "idle"
Progress == <>(IF Agree THEN result = "complete" ELSE result = "declined")
=============================================================================

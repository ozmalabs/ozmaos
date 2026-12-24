//! Executable specification only. No IPC, secret bytes, random handles or storage.
//! A mutable borrow models a serialized broker transaction. All IDs are synthetic.
#![cfg(test)]

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Action {
    DeliverOnce,
    Sign,
    Delegate,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Peer {
    mesh: u64,
    tenant: u64,
    principal: u64,
    device: u64,
    session_generation: u64,
    app_digest: u64,
    instance: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Scope {
    peer: Peer,
    vault: u64,
    item: u64,
    action: Action,
    purpose: u64,
    audience: &'static str,
    destination_generation: u64,
}

#[derive(Clone, Copy)]
struct State {
    allowed: Scope,
    epoch: u64,
    revision: u64,
    active: bool,
    unlocked: bool,
    online: bool,
    provider_supports_action: bool,
    consent_or_service_policy: bool,
}

#[derive(Debug, PartialEq)]
enum Refusal {
    Denied,
    Locked,
    Unavailable,
    Unsupported,
    Expired,
    Spent,
}

#[derive(Debug, PartialEq)]
struct Lease {
    scope: Scope,
    epoch: u64,
    revision: u64,
    expiry: u64,
    spent: bool,
}

impl State {
    fn check(self, scope: Scope, revision: u64) -> Result<(), Refusal> {
        if !self.active || !self.consent_or_service_policy || self.allowed != scope {
            return Err(Refusal::Denied);
        }
        if !self.online {
            return Err(Refusal::Unavailable);
        }
        if !self.unlocked {
            return Err(Refusal::Locked);
        }
        if revision != self.revision {
            return Err(Refusal::Unavailable);
        }
        if !self.provider_supports_action {
            return Err(Refusal::Unsupported);
        }
        Ok(())
    }

    fn issue(
        self,
        scope: Scope,
        revision: u64,
        now: u64,
        grant_end: u64,
    ) -> Result<Lease, Refusal> {
        self.check(scope, revision)?;
        let expiry = now.saturating_add(30).min(grant_end);
        if expiry <= now {
            return Err(Refusal::Expired);
        }
        Ok(Lease {
            scope,
            epoch: self.epoch,
            revision,
            expiry,
            spent: false,
        })
    }
}

impl Lease {
    fn consume(&mut self, state: State, observed: Scope, now: u64) -> Result<Action, Refusal> {
        if observed != self.scope || self.epoch != state.epoch {
            return Err(Refusal::Denied);
        }
        if self.spent {
            return Err(Refusal::Spent);
        }
        if now >= self.expiry {
            return Err(Refusal::Expired);
        }
        state.check(observed, self.revision)?;
        self.spent = true; // before provider dispatch, including uncertain outcomes
        Ok(self.scope.action)
    }
}

const PEER: Peer = Peer {
    mesh: 1,
    tenant: 1,
    principal: 1,
    device: 1,
    session_generation: 1,
    app_digest: 1,
    instance: 1,
};
const WEB: Scope = Scope {
    peer: PEER,
    vault: 1,
    item: 1,
    action: Action::DeliverOnce,
    purpose: 1,
    audience: "https://login.example",
    destination_generation: 1,
};
const LIVE: State = State {
    allowed: WEB,
    epoch: 1,
    revision: 3,
    active: true,
    unlocked: true,
    online: true,
    provider_supports_action: true,
    consent_or_service_policy: true,
};

#[test]
fn exact_binding_at_issue_and_use() {
    let mut wrong = vec![
        Scope { vault: 2, ..WEB },
        Scope { item: 2, ..WEB },
        Scope {
            action: Action::Sign,
            ..WEB
        },
        Scope { purpose: 2, ..WEB },
        Scope {
            audience: "https://sub.login.example",
            ..WEB
        },
        Scope {
            audience: "https://login.example:444",
            ..WEB
        },
        Scope {
            destination_generation: 2,
            ..WEB
        },
    ];
    for peer in [
        Peer { mesh: 2, ..PEER },
        Peer { tenant: 2, ..PEER },
        Peer {
            principal: 2,
            ..PEER
        },
        Peer { device: 2, ..PEER },
        Peer {
            session_generation: 2,
            ..PEER
        },
        Peer {
            app_digest: 2,
            ..PEER
        },
        Peer {
            instance: 2,
            ..PEER
        },
    ] {
        wrong.push(Scope { peer, ..WEB });
    }
    let mut lease = LIVE.issue(WEB, 3, 1, 90).unwrap();
    for other in wrong {
        assert_eq!(LIVE.issue(other, 3, 1, 90), Err(Refusal::Denied));
        assert_eq!(lease.consume(LIVE, other, 2), Err(Refusal::Denied));
    }
}

#[test]
fn change_after_issue() {
    for changed in [
        State {
            active: false,
            ..LIVE
        },
        State { epoch: 2, ..LIVE },
        State {
            revision: 4,
            ..LIVE
        },
        State {
            unlocked: false,
            ..LIVE
        },
        State {
            online: false,
            ..LIVE
        },
        State {
            provider_supports_action: false,
            ..LIVE
        },
        State {
            consent_or_service_policy: false,
            ..LIVE
        },
    ] {
        let mut lease = LIVE.issue(WEB, 3, 1, 90).unwrap();
        assert!(lease.consume(changed, WEB, 2).is_err());
    }
}

#[test]
fn short_lifetime_and_no_replay() {
    for end in [10, 100] {
        let mut lease = LIVE.issue(WEB, 3, 1, end).unwrap();
        assert_eq!(lease.consume(LIVE, WEB, end.min(31)), Err(Refusal::Expired));
    }
    for action in [Action::Sign, Action::Delegate, Action::DeliverOnce] {
        let scope = Scope { action, ..WEB };
        let state = State {
            allowed: scope,
            ..LIVE
        };
        let mut lease = state.issue(scope, 3, 1, 90).unwrap();
        assert_eq!(lease.consume(state, scope, 2), Ok(action));
        assert_eq!(lease.consume(state, scope, 3), Err(Refusal::Spent));
    }
}

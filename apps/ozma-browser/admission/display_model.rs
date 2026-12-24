//! Test-only session policy model. This module has no launch or grant API.
//! A future trusted compositor would supply the endpoint and active generation.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Session {
    owner: u32,
    id: u64,
    generation: u64,
    display: u64,
}

#[derive(Clone, Copy)]
struct Binding {
    session: Session,
    instance: u64,
    artifact: [u8; 32],
}

#[derive(Clone, Copy)]
struct Authority {
    current: Option<Session>,
    expected_instance: u64,
    reviewed_artifact: [u8; 32],
    signed_required_display: bool,
    local_display_policy: bool,
    isolated_compositor: bool,
    supervisor_support: bool,
}

impl Authority {
    fn would_admit(&self, binding: Binding) -> bool {
        self.supervisor_support
            && self.signed_required_display
            && self.local_display_policy
            && self.isolated_compositor
            && self.current == Some(binding.session)
            && self.expected_instance == binding.instance
            && self.reviewed_artifact == binding.artifact
    }

    fn logout(&mut self, session: Session) {
        if self.current == Some(session) {
            self.current = None;
        }
    }
}

const SAMPLE: Binding = Binding {
    session: Session {
        owner: 1001,
        id: 4,
        generation: 7,
        display: 2,
    },
    instance: 1,
    artifact: [42; 32],
};

// This permissive fixture is hypothetical, never the actual host policy.
const FUTURE: Authority = Authority {
    current: Some(SAMPLE.session),
    expected_instance: SAMPLE.instance,
    reviewed_artifact: SAMPLE.artifact,
    signed_required_display: true,
    local_display_policy: true,
    isolated_compositor: true,
    supervisor_support: true,
};

#[test]
fn health_or_cookie_cannot_supply_a_missing_grant() {
    assert!(FUTURE.would_admit(SAMPLE));
    for denied in [
        Authority {
            current: None,
            ..FUTURE
        },
        Authority {
            supervisor_support: false,
            ..FUTURE
        },
        Authority {
            isolated_compositor: false,
            ..FUTURE
        },
        Authority {
            signed_required_display: false,
            ..FUTURE
        },
        Authority {
            local_display_policy: false,
            ..FUTURE
        },
        Authority {
            expected_instance: 2,
            ..FUTURE
        },
        Authority {
            reviewed_artifact: [0; 32],
            ..FUTURE
        },
    ] {
        assert!(!denied.would_admit(SAMPLE));
    }
}

#[test]
fn logout_and_reused_display_do_not_transfer_a_binding() {
    let mut authority = FUTURE;
    for other in [
        Session {
            owner: 1002,
            ..SAMPLE.session
        },
        Session {
            id: 5,
            ..SAMPLE.session
        },
        Session {
            display: 3,
            ..SAMPLE.session
        },
        Session {
            generation: 8,
            ..SAMPLE.session
        },
    ] {
        authority.logout(other);
        assert!(authority.would_admit(SAMPLE));
        assert!(!authority.would_admit(Binding {
            session: other,
            ..SAMPLE
        }));
    }
    authority.logout(SAMPLE.session);
    assert!(!authority.would_admit(SAMPLE));
    let renewed = Session {
        generation: 8,
        ..SAMPLE.session
    };
    authority.current = Some(renewed);
    assert!(!authority.would_admit(SAMPLE));
    assert!(authority.would_admit(Binding {
        session: renewed,
        ..SAMPLE
    }));
}

#![allow(dead_code)]
use crate::{
    chip::{
        ScopedNodeId,
    },
};

macro_rules! call_on_all_variants {
    ($self:expr, $method:ident $(, $args:expr)*) => {
        match $self {
            SessionUpdateDelegate::Stub(s) => s.$method($($args),*),
        }
    };
}

pub trait SessionUpdateDelegateTrait {
    fn update_peer_address(&mut self, peer_id: ScopedNodeId);
}

// TODO: remove this once we have the implementation
#[derive(Clone)]
pub struct Stub;

impl SessionUpdateDelegateTrait for Stub {
    fn update_peer_address(&mut self, _peer_id: ScopedNodeId) {}
}

#[derive(Clone)]
pub enum SessionUpdateDelegate {
    Stub(Stub),
}

impl SessionUpdateDelegateTrait for SessionUpdateDelegate {
    fn update_peer_address(&mut self, peer_id: ScopedNodeId) {
        call_on_all_variants!(self, update_peer_address, peer_id)
    }
}

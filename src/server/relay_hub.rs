//! Bounded transport-independent forwarding. Called only under the relay lock.
use super::relay_manager::{Allocation, Id, Member, RelayManager};
use std::{
	collections::HashMap,
	time::{Duration, Instant},
};
use tokio::sync::mpsc;

pub const MAX_GUEST: usize = 65507;
pub const MAX_UDP_GUEST: usize = 1118;
pub const QUEUE_AGE: Duration = Duration::from_secs(1);

pub struct Budget {
	start: Instant,
	bytes: usize,
	packets: usize,
}
impl Default for Budget {
	fn default() -> Self {
		Self {
			start: Instant::now(),
			bytes: 0,
			packets: 0,
		}
	}
}
impl Budget {
	pub fn take(&mut self, bytes: usize, limit: usize, packets: usize) -> bool {
		if self.start.elapsed() >= Duration::from_secs(1) {
			*self = Self::default();
		}
		if bytes > limit.saturating_sub(self.bytes) || self.packets >= packets {
			return false;
		}
		self.bytes += bytes;
		self.packets += 1;
		true
	}
}
#[derive(Clone)]
pub struct Datagram {
	pub source: Id,
	pub source_epoch: Id,
	pub source_binding: u64,
	pub target: Id,
	pub target_epoch: Id,
	pub target_binding: u64,
	pub sender: Member,
	pub recipient: Member,
	pub payload: Vec<u8>,
	pub created: Instant,
	pub route_generation: u64,
}
impl Datagram {
	pub fn new(a: &Allocation, b: &Allocation, payload: Vec<u8>) -> Self {
		Self {
			source: a.id,
			source_epoch: a.epoch,
			source_binding: a.binding_generation,
			target: b.id,
			target_epoch: b.epoch,
			target_binding: b.binding_generation,
			sender: a.member,
			recipient: b.member,
			payload,
			created: Instant::now(),
			route_generation: 1,
		}
	}
	pub fn valid(&self, m: &RelayManager) -> bool {
		let Some(a) = m.allocations.get(&self.source) else { return false };
		let Some(b) = m.allocations.get(&self.target) else { return false };
		m.relay_data_allowed(a.id, b.id, self.route_generation, &self.payload)
			&& self.created.elapsed() < QUEUE_AGE
			&& a.bound
			&& b.bound
			&& a.id != b.id
			&& a.epoch == self.source_epoch
			&& b.epoch == self.target_epoch
			&& a.binding_generation == self.source_binding
			&& b.binding_generation == self.target_binding
			&& a.member == self.sender
			&& b.member == self.recipient
			&& a.title == b.title
			&& a.room == b.room
			&& a.expires > Instant::now()
			&& b.expires > Instant::now()
	}
}
pub struct WsBinding {
	pub generation: u64,
	pub sender: mpsc::Sender<Datagram>,
	pub full_since: Option<Instant>,
}
#[derive(Default)]
pub struct Hub {
	pub ws: HashMap<Id, WsBinding>,
	pub udp: Option<mpsc::Sender<Datagram>>,
	global: Budget,
	accounts: HashMap<i64, Budget>,
	rooms: HashMap<([u8; 12], u64), Budget>,
}
impl Hub {
	pub fn allow(&mut self, a: &Allocation, bytes: usize) -> bool {
		self.global.take(bytes, 8 * 1024 * 1024, 8192)
			&& self.accounts.entry(a.user).or_default().take(bytes, 256 * 1024, 1024)
			&& self.rooms.entry((a.title, a.room)).or_default().take(bytes, 1024 * 1024, 4096)
	}
	pub fn cleanup(&mut self, allocations: &HashMap<Id, Allocation>) {
		self.accounts.retain(|u, _| allocations.values().any(|a| a.user == *u));
		self.rooms.retain(|r, _| allocations.values().any(|a| (a.title, a.room) == *r));
	}
}
impl RelayManager {
	pub fn destination(&self, a: &Allocation, member: Member) -> Option<Allocation> {
		self.allocations
			.values()
			.find(|b| b.id != a.id && b.title == a.title && b.room == a.room && b.member == member && b.bound && b.expires > Instant::now())
			.cloned()
	}
	// Closing a stalled receiver drops its bounded queue; the session detects its stale lease.
	pub fn enqueue_ws(&mut self, datagram: Datagram) -> bool {
		if !datagram.valid(self) {
			return false;
		}
		let id = datagram.target;
		let Some(binding) = self.hub.ws.get_mut(&id) else { return false };
		match binding.sender.try_send(datagram) {
			Ok(()) => {
				binding.full_since = None;
				true
			}
			Err(mpsc::error::TrySendError::Full(_)) => {
				if binding.full_since.get_or_insert_with(Instant::now).elapsed() >= QUEUE_AGE {
					let generation = binding.generation;
					self.unbind_ws(id, generation);
				}
				false
			}
			Err(_) => {
				let generation = binding.generation;
				self.unbind_ws(id, generation);
				false
			}
		}
	}
	pub fn unbind_ws(&mut self, id: Id, generation: u64) {
		if self.hub.ws.get(&id).is_some_and(|b| b.generation == generation) {
			self.hub.ws.remove(&id);
			if let Some(a) = self.allocations.get_mut(&id) {
				a.bound = false;
			}
		}
	}
}

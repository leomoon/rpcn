use super::*;
use crate::server::relay_manager::{Id, LIFETIME};
impl Client {
	pub(super) fn relay_command(&self, command: u16, data: &[u8]) -> Vec<u8> {
		let failure = |code| vec![code];
		if !self.relay_negotiated || !self.authentified {
			return failure(1);
		}
		let config = self.config.read().relay.clone();
		if config.flags() == 0 {
			return failure(3);
		}
		if command == 0x7003 {
			if data.len() != 51 {
				return failure(4);
			}
			let id: Id = data[..16].try_into().unwrap();
			let epoch: Id = data[16..32].try_into().unwrap();
			let target = crate::server::relay_manager::Member {
				id: u16::from_le_bytes(data[32..34].try_into().unwrap()),
				generation: u64::from_le_bytes(data[34..42].try_into().unwrap()),
			};
			let generation = u64::from_le_bytes(data[42..50].try_into().unwrap());
			let rooms = self.shared.room_manager.read();
			let mut relay = self.shared.relay.write();
			let Some(a) = relay.allocations.get(&id) else { return failure(2) };
			if a.epoch != epoch || a.login != self.relay_login || a.user != self.client_info.user_id || rooms.relay_member(&a.title, a.room, a.user) != Some(a.member) {
				return failure(1);
			}
			return match relay.select_route(id, target, generation, data[50]) {
				Ok(()) => {
					let mut b = vec![0];
					target.encode(&mut b);
					b.extend(generation.to_le_bytes());
					b
				}
				Err(code) => failure(code),
			};
		}
		if command == 0x7000 {
			if data.len() != 20 {
				return failure(4);
			}
			let title: ComId = data[..12].try_into().unwrap();
			let room = u64::from_le_bytes(data[12..].try_into().unwrap());
			let rooms = self.shared.room_manager.read();
			let Some(member) = rooms.relay_member(&title, room, self.client_info.user_id) else {
				return failure(1);
			};
			let mut relay = self.shared.relay.write();
			let mut allocated = relay.allocate(self.client_info.user_id, self.relay_login, title, room, member);
			if let Ok(a) = allocated.as_mut() {
				a.npid = self.client_info.npid.clone();
				a.issue_ticket(&config);
				if let Some(saved) = relay.allocations.get_mut(&a.id) {
					*saved = a.clone();
				}
			}
			relay.channels.insert(self.relay_login, self.channel_sender.clone());
			match allocated {
				Ok(a) => {
					relay.notify_ready(a.id);
					let mut b = vec![0];
					b.extend(a.reply(&config));
					b
				}
				Err(e) => failure(e),
			}
		} else if command == 0x7001 || command == 0x7002 {
			if data.len() != 32 {
				return failure(4);
			}
			let id: Id = data[..16].try_into().unwrap();
			let epoch: Id = data[16..].try_into().unwrap();
			let rooms = self.shared.room_manager.read();
			let mut relay = self.shared.relay.write();
			relay.expire();
			let Some(a) = relay.allocations.get_mut(&id) else {
				return failure(if command == 0x7002 { 0 } else { 2 });
			};
			if a.epoch != epoch || a.login != self.relay_login || a.user != self.client_info.user_id {
				return failure(1);
			}
			if rooms.relay_member(&a.title, a.room, a.user) != Some(a.member) {
				relay.release(id);
				return failure(1);
			}
			if command == 0x7002 {
				relay.release(id);
				return vec![0];
			}
			a.expires = std::time::Instant::now() + LIFETIME;
			a.issue_ticket(&config);
			let mut b = vec![0];
			b.extend(60u32.to_le_bytes());
			b.extend((a.ticket.len() as u16).to_le_bytes());
			b.extend(&a.ticket);
			b
		} else {
			failure(3)
		}
	}
}

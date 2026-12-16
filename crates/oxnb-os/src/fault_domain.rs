//! Module 7: `fault_domain` — Driver/Service Fault Isolation, Watchdog Fuel,
//! Automatic Restart (closes Asterinas panic loophole), and `Semisolate` Domain State.

use alloc::collections::BTreeMap;
use alloc::string::String;
use oxnb_proto::sys::SysError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainState {
    Running,
    Restarting,
    FrozenByAegis,
}

#[derive(Debug, Clone)]
pub struct FaultDomain {
    pub domain_id: u32,
    pub name: String,
    pub state: DomainState,
    pub watchdog_fuel: u32,
    pub initial_fuel: u32,
    pub restart_count: u32,
    pub freeze_reason: Option<String>,
}

pub struct DomainManager {
    domains: BTreeMap<u32, FaultDomain>,
    next_id: u32,
}

impl DomainManager {
    pub fn new() -> Self {
        Self {
            domains: BTreeMap::new(),
            next_id: 1,
        }
    }

    pub fn spawn_domain(&mut self, name: &str, watchdog_fuel: u32) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        self.domains.insert(
            id,
            FaultDomain {
                domain_id: id,
                name: String::from(name),
                state: DomainState::Running,
                watchdog_fuel: watchdog_fuel.max(1),
                initial_fuel: watchdog_fuel.max(1),
                restart_count: 0,
                freeze_reason: None,
            },
        );
        id
    }

    pub fn consume_fuel(&mut self, domain_id: u32, units: u32) -> Result<(), SysError> {
        let d = self.domains.get_mut(&domain_id).ok_or(SysError::NoEnt)?;
        if d.state == DomainState::FrozenByAegis {
            return Err(SysError::AegisFrozen);
        }
        if units >= d.watchdog_fuel {
            d.watchdog_fuel = 0;
            d.state = DomainState::Restarting;
            return Err(SysError::Busy);
        }
        d.watchdog_fuel -= units;
        Ok(())
    }

    /// Record a driver crash/panic/timeout and restart it cleanly without kernel panic.
    pub fn record_fault_and_restart(&mut self, domain_id: u32) -> Result<u32, SysError> {
        let d = self.domains.get_mut(&domain_id).ok_or(SysError::NoEnt)?;
        d.restart_count += 1;
        d.watchdog_fuel = d.initial_fuel;
        d.state = DomainState::Running;
        Ok(d.restart_count)
    }

    pub fn freeze_domain(&mut self, domain_id: u32, reason: &str) {
        if let Some(d) = self.domains.get_mut(&domain_id) {
            d.state = DomainState::FrozenByAegis;
            d.freeze_reason = Some(String::from(reason));
        }
    }

    pub fn is_frozen(&self, domain_id: u32) -> bool {
        self.domains
            .get(&domain_id)
            .map(|d| d.state == DomainState::FrozenByAegis)
            .unwrap_or(false)
    }

    pub fn get(&self, domain_id: u32) -> Option<&FaultDomain> {
        self.domains.get(&domain_id)
    }
}

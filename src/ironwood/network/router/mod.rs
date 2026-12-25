pub mod types;

use crate::ironwood::{
    errors::Error,
    network::{
        Bloom,
        bloomfilter::Blooms,
        config::Config,
        crypto::{Crypto, PublicKey, public_key_less},
        peer::PeerHandle,
        traffic::Traffic,
        wire::PeerPort,
    },
};
use ed25519_dalek::{Signature, Signer};
use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant},
};
use tracing::{debug, trace};
pub use types::{RouterAnnounce, RouterInfo, RouterSigReq, RouterSigRes};

/// `time.Duration(^uint32(0))` из Go — задержка ещё не замерена.
pub const ROUTER_UNKNOWN_LATENCY: Duration = Duration::from_millis(u32::MAX as u64);

/// `routerPath { root, path }`.
#[derive(Debug, Clone)]
pub struct RouterPath {
    pub root: PublicKey,
    pub path: Vec<PeerPort>,
}

struct PeerEntry {
    handle: Arc<dyn PeerHandle>,
}

/// Результат `Router::handle_traffic` — кто исполняет действие.
pub enum TrafficAction {
    /// Переслать next-hop'у.
    Forward(Arc<dyn PeerHandle>, Traffic),
    /// Трафик адресован нам — доставить в `recv_q`.
    DeliverLocal(Traffic),
    /// Маршрут потерян — pathfinder сгенерирует `pathBroken`.
    Broken(Traffic),
}

impl std::fmt::Debug for TrafficAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Forward(p, tr) => f
                .debug_struct("Forward")
                .field("next_hop", &p.key())
                .field("traffic", tr)
                .finish(),
            Self::DeliverLocal(tr) => f.debug_tuple("DeliverLocal").field(tr).finish(),
            Self::Broken(tr) => f.debug_tuple("Broken").field(tr).finish(),
        }
    }
}

struct Candidate {
    handle: Arc<dyn PeerHandle>,
    dist: u64,
    cost: u64,
    order: u64,
}

/// Identity пира по адресу данных (без vtable). `Arc<dyn PeerHandle>`
/// держит объект по стабильному адресу; адрес уникален на время жизни `Arc`.
fn peer_identity(p: &dyn PeerHandle) -> usize {
    std::ptr::from_ref(p).cast::<()>() as usize
}

fn arc_identity(p: &Arc<dyn PeerHandle>) -> usize {
    Arc::as_ptr(p).cast::<()>() as usize
}

/// `struct router`.
pub struct Router {
    crypto: Arc<Crypto>,
    config: Config,

    pub infos: HashMap<PublicKey, RouterInfo>,
    cache: HashMap<PublicKey, RouterPath>,

    peers: HashMap<PublicKey, Vec<PeerEntry>>,
    lags: HashMap<usize, Duration>,
    requests: HashMap<PublicKey, RouterSigReq>,
    sig_req_sent_at: HashMap<usize, Instant>,
    responses: HashMap<PublicKey, RouterSigRes>,
    responded: HashSet<usize>,
    sent: HashMap<PublicKey, HashSet<PublicKey>>,

    blooms: Blooms,
    refresh: bool,
    do_root1: bool,
    do_root2: bool,
    self_refresh_at: Instant,
    info_seen: HashMap<PublicKey, Instant>,
}

impl Router {
    #[must_use]
    pub fn new(crypto: Arc<Crypto>, config: Config) -> Self {
        Self {
            crypto,
            config,
            infos: HashMap::new(),
            cache: HashMap::new(),
            peers: HashMap::new(),
            lags: HashMap::new(),
            requests: HashMap::new(),
            sig_req_sent_at: HashMap::new(),
            responses: HashMap::new(),
            responded: HashSet::new(),
            sent: HashMap::new(),
            blooms: Blooms::new(),
            refresh: false,
            do_root1: false,
            do_root2: false,
            self_refresh_at: Instant::now(),
            info_seen: HashMap::new(),
        }
    }

    #[must_use]
    pub const fn config(&self) -> &Config {
        &self.config
    }
    #[must_use]
    pub const fn blooms(&self) -> &Blooms {
        &self.blooms
    }

    /// Есть ли прямой пир с ключом `key`.
    #[must_use]
    pub fn is_peer(&self, key: &PublicKey) -> bool {
        self.peers.contains_key(key)
    }

    #[must_use]
    pub fn best_peer_for(&self, key: &PublicKey) -> Option<Arc<dyn PeerHandle>> {
        self.peers
            .get(key)
            .and_then(|v| v.iter().min_by_key(|e| e.handle.prio()))
            .map(|e| Arc::clone(&e.handle))
    }

    /// Текущая сглаженная задержка прямого пира (диагностика).
    #[must_use]
    pub fn lag(&self, key: &PublicKey) -> Option<Duration> {
        let handle = self.best_peer_for(key)?;
        self.lags.get(&peer_identity(handle.as_ref())).copied()
    }

    /// Периодическое обслуживание (Go `_doMaintenance`): сброс кэша,
    /// истечение чужих `infos`, выбор родителя, рассылка announce, Bloom'ы.
    pub fn do_maintenance(&mut self) {
        self.cache.clear();
        self.expire_infos();
        if Instant::now() >= self.self_refresh_at {
            self.refresh = true;
            self.self_refresh_at = Instant::now() + self.config.router_refresh;
        }
        self.fix();
        self.send_announces();
        self.fix_blooms_on_tree();
        self.send_all_blooms();
    }

    fn expire_infos(&mut self) {
        let self_key = *self.crypto.public_key();
        let timeout = self.config.router_timeout;
        let now = Instant::now();
        let expired: Vec<PublicKey> = self
            .info_seen
            .iter()
            .filter(|(k, seen)| **k != self_key && now.duration_since(**seen) >= timeout)
            .map(|(k, _)| *k)
            .collect();
        for key in expired {
            self.infos.remove(&key);
            self.info_seen.remove(&key);
            for sent in self.sent.values_mut() {
                sent.remove(&key);
            }
        }
    }

    fn peer_cost(&self, handle: &Arc<dyn PeerHandle>) -> u64 {
        let ms = self
            .lags
            .get(&arc_identity(handle))
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        ms.max(1)
    }

    /// Go `_fix`: выбрать лучшего родителя/корень.
    fn fix(&mut self) {
        let self_key = *self.crypto.public_key();
        let Some(self_info) = self.infos.get(&self_key).copied() else {
            return;
        };

        let (mut best_root, mut best_parent, mut best_cost) =
            if self.peers.contains_key(&self_info.parent)
                && let Some((root, dists)) = self.get_root_and_dists(self_key)
                && public_key_less(&root, &self_key)
            {
                let mut cost = u64::MAX;
                if let Some(peers) = self.peers.get(&self_info.parent) {
                    for p in peers {
                        let c = dists
                            .get(&root)
                            .copied()
                            .unwrap_or(0)
                            .saturating_mul(self.peer_cost(&p.handle));
                        cost = cost.min(c);
                    }
                }
                (root, self_info.parent, cost)
            } else {
                (self_key, self_key, u64::MAX)
            };

        let response_keys: Vec<PublicKey> = self.responses.keys().copied().collect();
        for pk in response_keys {
            if !self.infos.contains_key(&pk) {
                continue;
            }
            let Some((p_root, p_dists)) = self.get_root_and_dists(pk) else {
                continue;
            };
            if p_dists.contains_key(&self_key) {
                continue;
            }
            let mut cost = u64::MAX;
            if let Some(peers) = self.peers.get(&pk) {
                for p in peers {
                    let c = p_dists
                        .get(&p_root)
                        .copied()
                        .unwrap_or(0)
                        .saturating_add(1)
                        .saturating_mul(self.peer_cost(&p.handle));
                    cost = cost.min(c);
                }
            }

            if public_key_less(&p_root, &best_root) {
                best_root = p_root;
                best_parent = pk;
                best_cost = cost;
            } else if p_root != best_root {
                continue;
            }
            let refresh_better = self.refresh && cost.saturating_mul(2) < best_cost;
            let parent_better = best_parent != self_info.parent && cost < best_cost;
            if refresh_better || parent_better {
                best_root = p_root;
                best_parent = pk;
                best_cost = cost;
            }
        }

        let self_port = self_info.res.port;
        let port_changed = self
            .responses
            .get(&best_parent)
            .is_some_and(|res| res.port != self_port);

        if self.refresh
            || self.do_root1
            || self.do_root2
            || self_info.parent != best_parent
            || port_changed
        {
            let res = self.responses.get(&best_parent).copied();
            if let Some(res) = res
                && best_root != self_key
                && self.use_response(best_parent, &res)
            {
                debug!(
                    parent = %crate::config::hex(best_parent.as_bytes()),
                    root = %crate::config::hex(best_root.as_bytes()),
                    cost = best_cost,
                    "router: parent selected"
                );
                self.refresh = false;
                self.do_root1 = false;
                self.do_root2 = false;
                self.send_reqs();
            } else if self.do_root2 {
                self.become_root();
                self.refresh = false;
                self.do_root1 = false;
                self.do_root2 = false;
                self.send_reqs();
            } else if !self.do_root1 {
                self.do_root1 = true;
            }
        }
    }

    fn use_response(&mut self, peer_key: PublicKey, res: &RouterSigRes) -> bool {
        let self_key = *self.crypto.public_key();
        let sig = self
            .crypto
            .private_key()
            .sign(&res.bytes_for_sig(&self_key, &peer_key));
        let info = RouterInfo {
            parent: peer_key,
            res: *res,
            sig,
        };
        let ann = info.get_announce(self_key);
        self.update(&ann)
    }

    fn send_reqs(&mut self) {
        self.send_reqs_at(Instant::now());
    }

    fn send_reqs_at(&mut self, now: Instant) {
        self.requests.clear();
        self.responses.clear();
        let keys: Vec<PublicKey> = self.peers.keys().copied().collect();
        debug!(peers = keys.len(), "router: sending SigReq round");
        for key in keys {
            let req = self.new_req();
            self.requests.insert(key, req);
            let peers: Vec<Arc<dyn PeerHandle>> = self
                .peers
                .get(&key)
                .map_or_default(|v| v.iter().map(|e| Arc::clone(&e.handle)).collect());
            for p in peers {
                self.responded.remove(&arc_identity(&p));
                self.sig_req_sent_at.insert(arc_identity(&p), now);
                trace!(
                    peer = %crate::config::hex(key.as_bytes()),
                    seq = req.seq,
                    nonce = req.nonce,
                    "router: SigReq -> peer"
                );
                p.send_sig_req(&req);
            }
        }
    }

    fn send_announces(&mut self) {
        let self_key = *self.crypto.public_key();
        let self_anc = self.get_ancestry(self_key);
        let peer_keys: Vec<PublicKey> = self.sent.keys().copied().collect();
        for peer_key in peer_keys {
            let peer_anc = self.get_ancestry(peer_key);
            let mut to_send = Vec::new();
            for k in self_anc.iter().chain(peer_anc.iter()) {
                if let Some(sent) = self.sent.get_mut(&peer_key)
                    && sent.insert(*k)
                {
                    to_send.push(*k);
                }
            }
            let mut anns = Vec::new();
            for k in to_send {
                if let Some(info) = self.infos.get(&k) {
                    anns.push(info.get_announce(k));
                }
            }
            let peers: Vec<Arc<dyn PeerHandle>> = self
                .peers
                .get(&peer_key)
                .map_or_default(|v| v.iter().map(|e| Arc::clone(&e.handle)).collect());
            for p in peers {
                for ann in &anns {
                    p.send_announce(ann);
                }
            }
        }
    }

    #[must_use]
    pub const fn crypto(&self) -> &Arc<Crypto> {
        &self.crypto
    }

    pub fn reset_cache(&mut self) {
        self.cache.clear();
    }

    // ────────────── Announce / SigReq / SigRes ──────────────

    #[must_use]
    pub fn new_req(&self) -> RouterSigReq {
        let mut nonce = [0u8; 8];
        let _ = getrandom::fill(&mut nonce);
        let seq = self
            .infos
            .get(self.crypto.public_key())
            .map_or(0, |i| i.res.req.seq)
            + 1;
        RouterSigReq {
            seq,
            nonce: u64::from_be_bytes(nonce),
        }
    }
    /// `func (bs *blooms) xKey(key)` — трансформация ключа для Bloom'а.
    #[must_use]
    pub fn x_key(&self, key: &[u8; 32]) -> [u8; 32] {
        (self.config.bloom_transform)(key)
    }
    pub fn handle_bloom(&mut self, peer: &dyn PeerHandle, b: &Bloom) {
        self.blooms.handle_bloom(&peer.key(), b.clone());
    }
    pub fn become_root(&mut self) -> bool {
        let req = self.new_req();
        let self_key = *self.crypto.public_key();

        let unsigned = RouterSigRes {
            req,
            port: 0,
            psig: Signature::from_bytes(&[0u8; 64]),
        };
        let psig = self
            .crypto
            .private_key()
            .sign(&unsigned.bytes_for_sig(&self_key, &self_key));

        let res = RouterSigRes { req, port: 0, psig };
        let ann = RouterAnnounce {
            key: self_key,
            parent: self_key,
            res,
            sig: psig,
        };
        self.update(&ann)
    }

    /// Принять/отклонить announce. Порядок проверок **обязан** совпадать
    /// на всех узлах. Сбрасывает `cache` и `sent[*][ann.key]` при успехе.
    pub fn update(&mut self, ann: &RouterAnnounce) -> bool {
        if let Some(info) = self.infos.get(&ann.key) {
            match ann.res.req.seq.cmp(&info.res.req.seq) {
                Ordering::Less => return false,
                Ordering::Greater => {}
                Ordering::Equal => {
                    if public_key_less(&info.parent, &ann.parent) {
                        return false;
                    }
                    let parent_better = public_key_less(&ann.parent, &info.parent);
                    let same_parent_and_nonce_better =
                        ann.parent == info.parent && ann.res.req.nonce < info.res.req.nonce;
                    if !(parent_better || same_parent_and_nonce_better) {
                        return false;
                    }
                }
            }
        }

        self.cache.clear();
        for sent in self.sent.values_mut() {
            sent.remove(&ann.key);
        }

        let info = RouterInfo {
            parent: ann.parent,
            res: ann.res,
            sig: ann.sig,
        };
        let is_self = ann.key == *self.crypto.public_key();
        self.infos.insert(ann.key, info);
        self.info_seen.insert(ann.key, Instant::now());
        if is_self {
            self.self_refresh_at = Instant::now() + self.config.router_refresh;
        }
        true
    }

    /// `ProtoSigReq`: строим подписанный `res` и шлём назад.
    pub fn handle_request(&mut self, peer: &dyn PeerHandle, req: &RouterSigReq) {
        let self_key = *self.crypto.public_key();
        let peer_key = peer.key();

        let placeholder = RouterSigRes {
            req: *req,
            port: peer.port(),
            psig: Signature::from_bytes(&[0u8; 64]),
        };
        let psig = self
            .crypto
            .private_key()
            .sign(&placeholder.bytes_for_sig(&peer_key, &self_key));

        let res = RouterSigRes {
            req: *req,
            port: peer.port(),
            psig,
        };
        peer.send_sig_res(&res);
    }

    /// `ProtoSigRes`: проверка подписи + обновление `responses`/`responded`/`lags`.
    ///
    /// # Errors
    /// [`Error::BAD_MESSAGE`] если подпись не сходится.
    pub fn handle_response(
        &mut self,
        peer: &dyn PeerHandle,
        res: &RouterSigRes,
    ) -> Result<(), Error> {
        self.handle_response_at(peer, res, Instant::now())
    }

    fn handle_response_at(
        &mut self,
        peer: &dyn PeerHandle,
        res: &RouterSigRes,
        now: Instant,
    ) -> Result<(), Error> {
        let self_key = *self.crypto.public_key();
        let peer_key = peer.key();
        if !res.check(&self_key, &peer_key) {
            debug!(
                peer = %crate::config::hex(peer_key.as_bytes()),
                "router: SigRes signature rejected"
            );
            return Err(Error::BAD_MESSAGE);
        }

        let key = peer_key;
        let peer_id = peer_identity(peer);
        trace!(
            peer = %crate::config::hex(key.as_bytes()),
            seq = res.req.seq,
            nonce = res.req.nonce,
            "router: SigRes <- peer"
        );

        if !self.responses.contains_key(&key)
            && let Some(our_req) = self.requests.get(&key)
            && *our_req == res.req
        {
            self.responses.insert(key, *res);
        }

        if let Some(our_req) = self.requests.get(&key)
            && *our_req == res.req
            && let Some(sent_at) = self.sig_req_sent_at.get(&peer_id).copied()
            && self.responded.insert(peer_id)
        {
            let rtt = now.saturating_duration_since(sent_at);
            let lag = self
                .lags
                .get(&peer_id)
                .copied()
                .unwrap_or(ROUTER_UNKNOWN_LATENCY);
            let next = if lag == ROUTER_UNKNOWN_LATENCY {
                rtt * 2
            } else {
                let prev = lag;
                lag * 7 / 8 + rtt.min(prev * 2) / 8
            };
            self.lags.insert(peer_id, next);
            trace!(
                peer = %crate::config::hex(key.as_bytes()),
                rtt_us = rtt.as_micros(),
                lag_us = next.as_micros(),
                "router: RTT sample"
            );
        } else {
            trace!(
                peer = %crate::config::hex(key.as_bytes()),
                seq = res.req.seq,
                nonce = res.req.nonce,
                "router: stale or duplicate SigRes ignored"
            );
        }
        Ok(())
    }

    /// `ProtoAnnounce`: проверка подписи + `update` + `sent`-трекинг.
    /// В случае, если наш info лучше присланного, шлём его обратно.
    ///
    /// # Errors
    /// [`Error::BAD_MESSAGE`] если подпись не сходится.
    pub fn handle_announce(
        &mut self,
        peer: &dyn PeerHandle,
        ann: &RouterAnnounce,
    ) -> Result<(), Error> {
        if !ann.check() {
            return Err(Error::BAD_MESSAGE);
        }
        if self.update(ann) {
            if ann.key == *self.crypto.public_key() {
                self.refresh = true;
            }
            self.sent.entry(peer.key()).or_default().insert(ann.key);
        } else {
            let new_info = RouterInfo {
                parent: ann.parent,
                res: ann.res,
                sig: ann.sig,
            };
            if let Some(old) = self.infos.get(&ann.key) {
                self.sent.entry(peer.key()).or_default().insert(ann.key);
                if new_info != *old {
                    peer.send_announce(&old.get_announce(ann.key));
                }
            }
        }
        Ok(())
    }

    // ────────────── Traffic ──────────────

    /// `ProtoTraffic`: маршрутизация + `watermark`-обновление.
    pub fn handle_traffic(&mut self, mut tr: Traffic) -> TrafficAction {
        let self_key = *self.crypto.public_key();
        trace!(
            source = %crate::config::hex(tr.source.as_bytes()),
            dest = %crate::config::hex(tr.dest.as_bytes()),
            bytes = tr.payload.len(),
            path = tr.path.len(),
            "router: traffic"
        );
        // Трафик, адресованный нам, всегда доставляем локально: даже с
        // пустым `path` (прямой пир) lookup не должен отправить его обратно.
        if tr.dest == self_key {
            return TrafficAction::DeliverLocal(tr);
        }
        let mut wm = tr.watermark;
        let next = self.lookup(&tr.path, Some(&mut wm));
        tr.watermark = wm;

        if let Some(p) = next {
            return TrafficAction::Forward(p, tr);
        }
        if tr.dest == self_key {
            return TrafficAction::DeliverLocal(tr);
        }
        TrafficAction::Broken(tr)
    }

    /// `sendTraffic(tr)` — упрощённая версия (без pathfinder-кэша).
    pub fn send_traffic(&mut self, tr: Traffic) -> TrafficAction {
        self.handle_traffic(tr)
    }

    // ────────────── Peer management ──────────────

    /// `add_peer`: регистрирует сессию. `true` — ключ новый.
    pub fn add_peer(&mut self, peer: &Arc<dyn PeerHandle>) -> bool {
        self.add_peer_at(peer, Instant::now())
    }

    fn add_peer_at(&mut self, peer: &Arc<dyn PeerHandle>, now: Instant) -> bool {
        let key = peer.key();
        let peer_id = arc_identity(peer);
        let is_new = !self.peers.contains_key(&key);

        self.peers.entry(key).or_default().push(PeerEntry {
            handle: Arc::clone(peer),
        });
        self.lags.insert(peer_id, ROUTER_UNKNOWN_LATENCY);
        debug!(
            peer = %crate::config::hex(key.as_bytes()),
            is_new,
            peers = self.peers.get(&key).map_or(0, Vec::len),
            "router: peer added"
        );

        if is_new {
            self.sent.insert(key, HashSet::new());
            self.blooms.add_info(key);
        } else {
            let resent: Vec<PublicKey> = self
                .sent
                .get(&key)
                .map_or_default(|s| s.iter().copied().collect());
            for k in resent {
                if let Some(info) = self.infos.get(&k) {
                    peer.send_announce(&info.get_announce(k));
                }
            }
        }

        if !self.requests.contains_key(&key) {
            let req = self.new_req();
            self.requests.insert(key, req);
        }
        let req = self.requests[&key];
        self.responded.remove(&peer_id);
        self.sig_req_sent_at.insert(peer_id, now);
        peer.send_sig_req(&req);

        is_new
    }

    /// `remove_peer`: снимает сессию с учёта.
    pub fn remove_peer(&mut self, peer: &Arc<dyn PeerHandle>) {
        let key = peer.key();
        let peer_id = arc_identity(peer);

        if let Some(list) = self.peers.get_mut(&key) {
            list.retain(|e| arc_identity(&e.handle) != peer_id);
            if list.is_empty() {
                self.peers.remove(&key);
                self.sent.remove(&key);
                self.requests.remove(&key);
                self.responses.remove(&key);
                self.blooms.remove_info(&key); // ← добавь
            } else {
                // Ре-отправить текущий `send` bloom остающимся пирам этого ключа.
                let bloom_to_send = self
                    .blooms
                    .iter()
                    .find(|(k, _)| **k == key)
                    .map(|(_, i)| i.send.clone());
                if let Some(b) = bloom_to_send {
                    let peers: Vec<Arc<dyn PeerHandle>> =
                        list.iter().map(|e| Arc::clone(&e.handle)).collect();
                    for p in peers {
                        p.send_bloom(&b);
                    }
                }
            }
        }
        self.lags.remove(&peer_id);
        self.sig_req_sent_at.remove(&peer_id);
        self.responded.remove(&peer_id);
        debug!(
            peer = %crate::config::hex(key.as_bytes()),
            remaining = self.peers.get(&key).map_or(0, Vec::len),
            "router: peer removed"
        );
    }

    pub fn iter_peers(&self) -> impl Iterator<Item = &Arc<dyn PeerHandle>> {
        self.peers
            .values()
            .flat_map(|v| v.iter().map(|e| &e.handle))
    }

    // ────────────── Tree ──────────────

    #[must_use]
    pub fn get_root_and_dists(
        &self,
        dest: PublicKey,
    ) -> Option<(PublicKey, HashMap<PublicKey, u64>)> {
        let mut dists = HashMap::new();
        let mut next = dest;
        let mut depth = 0u64;
        loop {
            if dists.contains_key(&next) {
                return None;
            }
            let info = self.infos.get(&next)?;
            dists.insert(next, depth);
            if info.parent == next {
                return Some((next, dists));
            }
            depth += 1;
            next = info.parent;
        }
    }

    #[must_use]
    pub fn get_root_and_path(&mut self, dest: PublicKey) -> (PublicKey, Vec<PeerPort>) {
        if let Some(cached) = self.cache.get(&dest) {
            return (cached.root, cached.path.clone());
        }
        let mut ports = Vec::new();
        let mut visited = HashSet::new();
        let mut next = dest;
        loop {
            if !visited.insert(next) {
                return (dest, Vec::new());
            }
            let Some(info) = self.infos.get(&next) else {
                return (dest, Vec::new());
            };
            if next == info.parent {
                break;
            }
            ports.push(info.res.port);
            next = info.parent;
        }
        let root = next;
        ports.reverse();
        self.cache.insert(
            dest,
            RouterPath {
                root,
                path: ports.clone(),
            },
        );
        (root, ports)
    }

    #[must_use]
    pub fn get_dist(&mut self, dest_path: &[PeerPort], key: PublicKey) -> u64 {
        let (root, key_path) = self.get_root_and_path(key);
        match self.infos.get(&root) {
            Some(info) if info.parent == root => {}
            _ => return u64::MAX,
        }
        let self_key = *self.crypto.public_key();
        let (self_root, _) = self.get_root_and_path(self_key);
        if root != self_root {
            return u64::MAX;
        }
        let end = dest_path.len().min(key_path.len());
        let mut common = 0;
        for i in 0..end {
            if key_path[i] == dest_path[i] {
                common += 1;
            } else {
                break;
            }
        }
        (key_path.len() + dest_path.len() - 2 * common) as u64
    }

    #[must_use]
    pub fn get_ancestry(&self, key: PublicKey) -> Vec<PublicKey> {
        let mut anc = Vec::with_capacity(32);
        self.backwards_ancestry(&mut anc, key);
        anc.reverse();
        anc
    }

    fn backwards_ancestry(&self, anc: &mut Vec<PublicKey>, mut key: PublicKey) {
        loop {
            if anc.contains(&key) {
                return;
            }
            match self.infos.get(&key) {
                Some(info) => {
                    anc.push(key);
                    key = info.parent;
                }
                None => return,
            }
        }
    }

    // ────────────── lookup ──────────────

    #[must_use]
    pub fn lookup(
        &mut self,
        path: &[PeerPort],
        watermark: Option<&mut u64>,
    ) -> Option<Arc<dyn PeerHandle>> {
        let self_key = *self.crypto.public_key();
        let self_dist = self.get_dist(path, self_key);

        let mut bound = u64::MAX;
        if let Some(w) = watermark {
            if self_dist < *w {
                bound = self_dist;
                *w = self_dist;
            } else {
                return None;
            }
        }

        let peer_keys: Vec<PublicKey> = self.peers.keys().copied().collect();
        let mut candidates: Vec<Candidate> = Vec::new();
        for k in &peer_keys {
            let dist = self.get_dist(path, *k);
            if dist >= bound {
                continue;
            }
            if let Some(entries) = self.peers.get(k)
                && let Some(min_prio) = entries.iter().map(|e| e.handle.prio()).min()
            {
                // Сравнивать ссылки разных пиров можно только по их
                // минимальному приоритету: дешёвая резервная ссылка не
                // должна участвовать в выборе вместо основной.
                for e in entries.iter().filter(|e| e.handle.prio() == min_prio) {
                    let pid = arc_identity(&e.handle);
                    let lag = self
                        .lags
                        .get(&pid)
                        .copied()
                        .unwrap_or(ROUTER_UNKNOWN_LATENCY);
                    let cost = u64::try_from(lag.as_millis()).unwrap_or(u64::MAX).max(1);
                    candidates.push(Candidate {
                        handle: Arc::clone(&e.handle),
                        dist,
                        cost,
                        order: e.handle.order(),
                    });
                }
            }
        }

        let mut best: Option<Candidate> = None;
        let mut best_cost = u64::MAX;
        let mut best_dist = u64::MAX;

        for c in candidates {
            let replace = match &best {
                None => true,
                Some(b) => {
                    let lhs = c.cost.saturating_mul(c.dist);
                    let rhs = best_cost.saturating_mul(best_dist);
                    match lhs.cmp(&rhs) {
                        Ordering::Less => true,
                        Ordering::Greater => false,
                        Ordering::Equal => match c.dist.cmp(&best_dist) {
                            Ordering::Less => true,
                            Ordering::Greater => false,
                            Ordering::Equal => match c.cost.cmp(&best_cost) {
                                Ordering::Less => true,
                                Ordering::Greater => false,
                                Ordering::Equal => c.order < b.order,
                            },
                        },
                    }
                }
            };
            if replace {
                best_cost = c.cost;
                best_dist = c.dist;
                best = Some(c);
            }
        }

        best.map(|c| c.handle)
    }
    fn fix_blooms_on_tree(&mut self) {
        let self_key = *self.crypto.public_key();
        let Some(self_info) = self.infos.get(&self_key) else {
            return;
        };
        let self_parent = self_info.parent;
        let keys: Vec<PublicKey> = self.blooms.iter().map(|(k, _)| *k).collect();
        for pk in keys {
            let was_on = self
                .blooms
                .iter()
                .find(|(k, _)| **k == pk)
                .is_some_and(|(_, i)| i.on_tree);
            let is_on =
                self_parent == pk || self.infos.get(&pk).is_some_and(|i| i.parent == self_key);
            if let Some(info) = self.blooms.get_mut(&pk) {
                info.on_tree = is_on;
                if was_on && !is_on {
                    info.send = Bloom::new();
                }
            }
            if was_on && !is_on {
                let peers: Vec<Arc<dyn PeerHandle>> = self
                    .peers
                    .get(&pk)
                    .map_or_default(|v| v.iter().map(|e| Arc::clone(&e.handle)).collect());
                let blank = Bloom::new();
                for p in peers {
                    p.send_bloom(&blank);
                }
            }
        }
    }

    fn compute_bloom_for(&mut self, key: PublicKey, keep_ones: bool) -> (Bloom, bool) {
        let self_key = *self.crypto.public_key();
        let xform = (self.config.bloom_transform)(self_key.as_bytes());

        let mut b = Bloom::new();
        b.add_bytes(&xform);

        let others: Vec<Bloom> = self
            .blooms
            .iter()
            .filter(|(k, info)| info.on_tree && **k != key)
            .map(|(_, info)| info.recv.clone())
            .collect();
        for other in &others {
            b.merge(other);
        }

        let Some(info) = self.blooms.get_mut(&key) else {
            return (b, true);
        };

        if keep_ones {
            if !info.z_dirty {
                let probe = {
                    let mut p = b.clone();
                    p.merge(&info.send);
                    p
                };
                if probe != b {
                    info.z_dirty = true;
                }
            }
            b.merge(&info.send);
        } else {
            info.z_dirty = false;
        }

        let is_new = b != info.send;
        if is_new {
            info.send = b.clone();
        } else {
            b = info.send.clone();
        }
        (b, is_new)
    }

    fn send_all_blooms(&mut self) {
        let keys: Vec<PublicKey> = self
            .blooms
            .iter()
            .filter(|(_, i)| i.on_tree)
            .map(|(k, _)| *k)
            .collect();
        for k in keys {
            let keep_ones = self
                .blooms
                .iter()
                .find(|(kk, _)| **kk == k)
                .is_some_and(|(_, i)| !i.z_dirty);
            let (b, is_new) = self.compute_bloom_for(k, keep_ones);
            let Some(info) = self.blooms.get_mut(&k) else {
                continue;
            };
            info.seq = info.seq.wrapping_add(1);
            let should_send = is_new || info.seq >= 3600;
            if should_send {
                info.seq = 0;
            }
            if should_send {
                let peers: Vec<Arc<dyn PeerHandle>> = self
                    .peers
                    .get(&k)
                    .map_or_default(|v| v.iter().map(|e| Arc::clone(&e.handle)).collect());
                for p in peers {
                    p.send_bloom(&b);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ironwood::network::{peer::OutFrame, wire::PeerPort};
    use ed25519_dalek::{Signature, Signer, SigningKey};
    use std::sync::Mutex;

    struct TestPeer {
        key: PublicKey,
        port: PeerPort,
        prio: u8,
        order: u64,
        sent: Mutex<Vec<OutFrame>>,
    }

    impl TestPeer {
        fn new(key: PublicKey, port: PeerPort, order: u64) -> Arc<Self> {
            Self::with_prio(key, port, order, 0)
        }

        fn with_prio(key: PublicKey, port: PeerPort, order: u64, prio: u8) -> Arc<Self> {
            Arc::new(Self {
                key,
                port,
                prio,
                order,
                sent: Mutex::new(Vec::new()),
            })
        }

        fn take_sig_reqs(&self) -> Vec<RouterSigReq> {
            let mut sent = self.sent.lock().expect("lock");
            let mut reqs = Vec::new();
            sent.retain(|frame| {
                if let OutFrame::SigReq(req) = frame {
                    reqs.push(*req);
                    false
                } else {
                    true
                }
            });
            reqs
        }
    }

    impl PeerHandle for TestPeer {
        fn key(&self) -> PublicKey {
            self.key
        }

        fn port(&self) -> PeerPort {
            self.port
        }

        fn prio(&self) -> u8 {
            self.prio
        }

        fn order(&self) -> u64 {
            self.order
        }

        fn send(&self, frame: OutFrame) {
            self.sent.lock().expect("lock").push(frame);
        }
    }

    fn test_router() -> (Router, SigningKey) {
        let node_sk = SigningKey::from_bytes(&[1u8; 32]);
        let peer_sk = SigningKey::from_bytes(&[2u8; 32]);
        let crypto = Arc::new(Crypto::from_signing_key(node_sk));
        let router = Router::new(crypto, Config::default());
        (router, peer_sk)
    }

    fn set_info(
        router: &mut Router,
        key: PublicKey,
        parent: PublicKey,
        port: PeerPort,
    ) {
        router.infos.insert(
            key,
            RouterInfo {
                parent,
                res: RouterSigRes {
                    req: RouterSigReq { seq: 1, nonce: 0 },
                    port,
                    psig: Signature::from_bytes(&[0u8; 64]),
                },
                sig: Signature::from_bytes(&[0u8; 64]),
            },
        );
    }

    fn sorted_tree() -> (Router, PublicKey, PublicKey, PublicKey) {
        let mut nodes: Vec<(SigningKey, PublicKey)> = (1u8..=3)
            .map(|seed| {
                let sk = SigningKey::from_bytes(&[seed; 32]);
                let pk = sk.verifying_key();
                (sk, pk)
            })
            .collect();
        nodes.sort_by(|a, b| a.1.as_bytes().cmp(b.1.as_bytes()));
        let root = nodes[0].1;
        let parent = nodes[1].1;
        let (self_sk, self_key) = nodes.pop().expect("self key");
        let mut router = Router::new(
            Arc::new(Crypto::from_signing_key(self_sk)),
            Config::default(),
        );
        set_info(&mut router, root, root, 0);
        set_info(&mut router, parent, root, 1);
        set_info(&mut router, self_key, parent, 2);
        (router, root, parent, self_key)
    }

    fn add_link(
        router: &mut Router,
        key: PublicKey,
        order: u64,
        prio: u8,
        lag_ms: u64,
    ) -> Arc<dyn PeerHandle> {
        let peer = TestPeer::with_prio(key, 1, order, prio);
        let handle: Arc<dyn PeerHandle> = peer;
        router.add_peer(&handle);
        router.lags.insert(
            arc_identity(&handle),
            Duration::from_millis(lag_ms),
        );
        handle
    }

    #[test]
    fn lookup_ignores_lower_preference_links() {
        for _ in 0..100 {
            let (mut router, root, parent, _) = sorted_tree();
            let root_link = add_link(&mut router, root, 12, 0, 40);
            let _primary = add_link(&mut router, parent, 10, 0, 100);
            let _backup = add_link(&mut router, parent, 11, 1, 1);
            let mut watermark = u64::MAX;
            let next = router
                .lookup(&[9], Some(&mut watermark))
                .expect("next hop");
            assert_eq!(next.key(), root_link.key());
        }
    }

    #[test]
    fn fix_adopts_new_port_from_same_parent() {
        let (mut router, _, parent, self_key) = sorted_tree();
        add_link(&mut router, parent, 10, 0, 10);
        (router.refresh, router.do_root1, router.do_root2) = (false, false, false);
        let mut res = RouterSigRes {
            req: RouterSigReq { seq: 2, nonce: 0 },
            port: 2,
            psig: Signature::from_bytes(&[0u8; 64]),
        };
        router.responses.insert(parent, res);
        router.fix();
        assert_eq!(router.infos[&self_key].res.port, 2);
        assert_eq!(router.infos[&self_key].parent, parent);

        res.port = 7;
        router.responses.insert(parent, res);
        router.fix();
        assert_eq!(router.infos[&self_key].res.port, 7);
        assert_eq!(router.infos[&self_key].parent, parent);
    }

    #[test]
    fn traffic_for_us_with_stale_coords_is_delivered() {
        let (mut router, root, _parent, self_key) = sorted_tree();
        add_link(&mut router, root, 12, 0, 40);
        let tr = Traffic {
            path: vec![9],
            from: Vec::new(),
            source: root,
            dest: self_key,
            watermark: u64::MAX,
            payload: vec![1],
        };
        assert!(matches!(
            router.handle_traffic(tr),
            TrafficAction::DeliverLocal(_)
        ));
    }

    #[test]
    fn traffic_for_others_with_stale_coords_is_forwarded() {
        let (mut router, root, _parent, _self_key) = sorted_tree();
        let root_link = add_link(&mut router, root, 12, 0, 40);
        let other = SigningKey::from_bytes(&[9u8; 32]).verifying_key();
        let tr = Traffic {
            path: vec![9],
            from: Vec::new(),
            source: root,
            dest: other,
            watermark: u64::MAX,
            payload: vec![1],
        };
        match router.handle_traffic(tr) {
            TrafficAction::Forward(peer, _) => assert_eq!(peer.key(), root_link.key()),
            action => panic!("expected forward, got {action:?}"),
        }
    }

    fn peer_handle(peer: &Arc<TestPeer>) -> Arc<dyn PeerHandle> {
        peer.clone()
    }

    fn signed_response(
        router: &Router,
        peer_sk: &SigningKey,
        req: RouterSigReq,
        port: PeerPort,
    ) -> RouterSigRes {
        let node = *router.crypto.public_key();
        let parent = peer_sk.verifying_key();
        let placeholder = RouterSigRes {
            req,
            port,
            psig: Signature::from_bytes(&[0u8; 64]),
        };
        let psig = peer_sk.sign(&placeholder.bytes_for_sig(&node, &parent));
        RouterSigRes {
            psig,
            ..placeholder
        }
    }

    #[test]
    fn rtt_uses_each_requests_send_time() {
        let (mut router, peer_sk) = test_router();
        let peer = TestPeer::new(peer_sk.verifying_key(), 7, 0);
        let handle = peer_handle(&peer);
        let peer_id = peer_identity(handle.as_ref());
        let t0 = Instant::now();

        router.add_peer_at(&handle, t0);
        let first_request = peer.take_sig_reqs().pop().expect("sig req");
        assert_eq!(router.sig_req_sent_at.get(&peer_id), Some(&t0));

        let first_response = signed_response(&router, &peer_sk, first_request, 7);
        router
            .handle_response_at(
                handle.as_ref(),
                &first_response,
                t0 + Duration::from_millis(100),
            )
            .expect("response");
        assert_eq!(router.lags[&peer_id], Duration::from_millis(200));

        // Следующий запрос уходит сильно позже. RTT должен считаться от него,
        // а не от момента подключения или первого запроса.
        let t1 = t0 + Duration::from_secs(3600);
        router.send_reqs_at(t1);
        let second_request = peer.take_sig_reqs().pop().expect("sig req");
        assert_eq!(router.sig_req_sent_at.get(&peer_id), Some(&t1));

        let second_response = signed_response(&router, &peer_sk, second_request, 7);
        router
            .handle_response_at(
                handle.as_ref(),
                &second_response,
                t1 + Duration::from_millis(5),
            )
            .expect("response");
        let lag = router.lags[&peer_id];
        assert!(
            lag >= Duration::from_millis(175) && lag < Duration::from_millis(200),
            "RTT must not include the hour between requests: {lag:?}"
        );
    }

    #[test]
    fn rtt_is_tracked_per_connection() {
        let (mut router, peer_sk) = test_router();
        let peer_a = TestPeer::new(peer_sk.verifying_key(), 7, 0);
        let peer_b = TestPeer::new(peer_sk.verifying_key(), 8, 1);
        let handle_a = peer_handle(&peer_a);
        let handle_b = peer_handle(&peer_b);
        let t0 = Instant::now();

        router.add_peer_at(&handle_a, t0);
        let request_a = peer_a.take_sig_reqs().pop().expect("sig req");
        router.add_peer_at(&handle_b, t0 + Duration::from_secs(10));
        let request_b = peer_b.take_sig_reqs().pop().expect("sig req");
        assert_eq!(request_a, request_b);

        let answer_a = signed_response(&router, &peer_sk, request_a, 7);
        router
            .handle_response_at(
                handle_a.as_ref(),
                &answer_a,
                t0 + Duration::from_millis(100),
            )
            .expect("response");
        let answer_b = signed_response(&router, &peer_sk, request_b, 8);
        router
            .handle_response_at(
                handle_b.as_ref(),
                &answer_b,
                t0 + Duration::from_secs(10) + Duration::from_millis(50),
            )
            .expect("response");

        assert_eq!(
            router.lags[&peer_identity(handle_a.as_ref())],
            Duration::from_millis(200)
        );
        assert_eq!(
            router.lags[&peer_identity(handle_b.as_ref())],
            Duration::from_millis(100)
        );
    }

    #[test]
    fn stale_response_does_not_update_rtt() {
        let (mut router, peer_sk) = test_router();
        let peer = TestPeer::new(peer_sk.verifying_key(), 7, 0);
        let handle = peer_handle(&peer);
        let peer_id = peer_identity(handle.as_ref());
        let t0 = Instant::now();

        router.add_peer_at(&handle, t0);
        let old_request = peer.take_sig_reqs().pop().expect("sig req");
        router.send_reqs_at(t0 + Duration::from_secs(30));
        let _new_req = peer.take_sig_reqs().pop().expect("sig req");

        let old_answer = signed_response(&router, &peer_sk, old_request, 7);
        router
            .handle_response_at(handle.as_ref(), &old_answer, t0 + Duration::from_secs(30))
            .expect("response");
        assert_eq!(router.lags[&peer_id], ROUTER_UNKNOWN_LATENCY);
    }

    #[test]
    fn duplicate_response_does_not_reset_rtt() {
        let (mut router, peer_sk) = test_router();
        let peer = TestPeer::new(peer_sk.verifying_key(), 7, 0);
        let handle = peer_handle(&peer);
        let peer_id = peer_identity(handle.as_ref());
        let t0 = Instant::now();

        router.add_peer_at(&handle, t0);
        let req = peer.take_sig_reqs().pop().expect("sig req");
        let res = signed_response(&router, &peer_sk, req, 7);

        router
            .handle_response_at(handle.as_ref(), &res, t0 + Duration::from_millis(100))
            .expect("response");
        router
            .handle_response_at(handle.as_ref(), &res, t0 + Duration::from_secs(5))
            .expect("response");
        assert_eq!(router.lags[&peer_id], Duration::from_millis(200));
    }
}

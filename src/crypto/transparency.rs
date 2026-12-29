use super::hash;
use crate::encoding::LpWriter;
use crate::objects::{AccountState, PeerAddress, Signed, TransparencyHead, TransparencyProof};
use crate::protocol::label;

/// The map key of an account: `H("SB transparency-key" || str(address))`.
#[must_use]
pub fn key(address: &PeerAddress) -> [u8; 32] {
    hash(
        &LpWriter::label(label::TRANSPARENCY_KEY)
            .str(&address.to_string())
            .finish(),
    )
}

/// The map value of an account log head.
#[must_use]
pub fn value(seq: i64, log_hash: &[u8]) -> [u8; 32] {
    hash(
        &LpWriter::label(label::TRANSPARENCY_VALUE)
            .int(seq)
            .lp(log_hash)
            .finish(),
    )
}

/// The history's leaf for a map root.
#[must_use]
pub fn epoch_leaf(index: i64, map_root: &[u8]) -> [u8; 32] {
    leaf_hash(
        &LpWriter::label(label::TRANSPARENCY_EPOCH)
            .int(index)
            .lp(map_root)
            .finish(),
    )
}

/// A Merkle log leaf, `H(0x00 || data)`.
#[must_use]
pub fn leaf_hash(data: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(data.len() + 1);
    input.push(0);
    input.extend_from_slice(data);
    hash(&input)
}

fn node(left: &[u8], right: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(1 + left.len() + right.len());
    input.push(1);
    input.extend_from_slice(left);
    input.extend_from_slice(right);
    hash(&input)
}

fn map_leaf(key: &[u8], value: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(1 + key.len() + value.len());
    input.push(0);
    input.extend_from_slice(key);
    input.extend_from_slice(value);
    hash(&input)
}

fn bit(key: &[u8], index: usize) -> u8 {
    (key[index / 8] >> (7 - index % 8)) & 1
}

/// Whether `value` is the value of `key` under a map root, by the siblings from the root down.
pub fn verify_map(root: &[u8], key: &[u8], value: &[u8], siblings: &[impl AsRef<[u8]>]) -> bool {
    if key.len() != 32 || value.len() != 32 || siblings.len() > 256 {
        return false;
    }
    let mut h = map_leaf(key, value);
    for depth in (0..siblings.len()).rev() {
        let sibling = siblings[depth].as_ref();
        if sibling.len() != 32 {
            return false;
        }
        h = if bit(key, depth) == 0 {
            node(&h, sibling)
        } else {
            node(sibling, &h)
        };
    }
    h.as_slice() == root
}

/// RFC 9162 inclusion proof of a leaf at `index` in a log of `size`.
pub fn verify_inclusion(
    leaf: &[u8],
    index: i64,
    size: i64,
    root: &[u8],
    path: &[impl AsRef<[u8]>],
) -> bool {
    if index < 0 || index >= size {
        return false;
    }
    let (mut fn_, mut sn) = (index, size - 1);
    let mut r = leaf.to_vec();
    for p in path {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = node(p.as_ref(), &r).to_vec();
            if fn_ & 1 == 0 {
                loop {
                    fn_ >>= 1;
                    sn >>= 1;
                    if fn_ & 1 != 0 || fn_ == 0 {
                        break;
                    }
                }
            }
        } else {
            r = node(&r, p.as_ref()).to_vec();
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && r == root
}

/// RFC 9162 consistency proof between a log's sizes `from` and `to`.
pub fn verify_consistency(
    from: i64,
    to: i64,
    from_root: &[u8],
    to_root: &[u8],
    proof: &[impl AsRef<[u8]>],
) -> bool {
    if from > to || from < 0 {
        return false;
    }
    if from == to {
        return proof.is_empty() && from_root == to_root;
    }
    if from == 0 {
        return proof.is_empty();
    }
    let mut path: Vec<&[u8]> = proof.iter().map(AsRef::as_ref).collect();
    if from.count_ones() == 1 {
        path.insert(0, from_root);
    }
    let Some((first, rest)) = path.split_first() else {
        return false;
    };
    let (mut fn_, mut sn) = (from - 1, to - 1);
    while fn_ & 1 == 1 {
        fn_ >>= 1;
        sn >>= 1;
    }
    let (mut fr, mut sr) = (first.to_vec(), first.to_vec());
    for c in rest {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            fr = node(c, &fr).to_vec();
            sr = node(c, &sr).to_vec();
            if fn_ & 1 == 0 {
                loop {
                    fn_ >>= 1;
                    sn >>= 1;
                    if fn_ & 1 != 0 || fn_ == 0 {
                        break;
                    }
                }
            }
        } else {
            sr = node(&sr, c).to_vec();
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && fr == from_root && sr == to_root
}

/// Whether a proof holds for an account's log head and extends the tree already known.
#[must_use]
pub fn verify(
    proof: &TransparencyProof,
    address: &PeerAddress,
    known_size: i64,
    known_root: Option<&[u8]>,
) -> bool {
    let head = &proof.head;
    if !head.verify_signature() || head.domain != address.domain() {
        return false;
    }
    if !verify_map(
        &head.map_root,
        &key(address),
        &value(proof.seq, &proof.hash),
        &proof.map,
    ) {
        return false;
    }
    if !verify_inclusion(
        &epoch_leaf(head.size - 1, &head.map_root),
        head.size - 1,
        head.size,
        &head.history_root,
        &proof.history,
    ) {
        return false;
    }
    match known_root {
        Some(root) if known_size > 0 => {
            known_size <= head.size
                && if known_size == head.size {
                    root == head.history_root.as_slice()
                } else {
                    verify_consistency(
                        known_size,
                        head.size,
                        root,
                        &head.history_root,
                        &proof.consistency,
                    )
                }
        }
        _ => true,
    }
}

/// Whether a receipt shows that the account's home listed the branch from `start` by `latest`: a proof of an entry of
/// the branch, by the domain the account lived at before it.
#[must_use]
pub fn verify_receipt(
    receipt: &TransparencyProof,
    state: &AccountState,
    start: i64,
    latest: i64,
) -> bool {
    receipt.seq >= start
        && state.extends_head(receipt.seq, &receipt.hash)
        && receipt.head.time <= latest
        && state
            .address_at(start - 1)
            .is_some_and(|home| verify(receipt, home, 0, None))
}

/// Whether the larger of two heads of a domain is also the later one.
#[must_use]
pub fn is_ordered(one: &TransparencyHead, other: &TransparencyHead) -> bool {
    match one.size.cmp(&other.size) {
        std::cmp::Ordering::Equal => true,
        std::cmp::Ordering::Less => one.time <= other.time,
        std::cmp::Ordering::Greater => other.time <= one.time,
    }
}

/// A Merkle log (RFC 9162 section 2.1) a server appends to and proves from. It is rebuilt by appending the stored leaves.
#[derive(Debug, Clone, Default)]
pub struct MerkleLog {
    /// The hashes of the complete subtrees of `2^level` leaves, the leaves themselves first.
    levels: Vec<Vec<[u8; 32]>>,
}

impl MerkleLog {
    /// An empty log.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many leaves it holds.
    pub fn size(&self) -> usize {
        self.levels.first().map_or(0, Vec::len)
    }

    /// Appends a leaf hash ([`leaf_hash`], [`epoch_leaf`]) and returns its index.
    pub fn append(&mut self, leaf: [u8; 32]) -> usize {
        let index = self.size();
        let (mut hash, mut at) = (leaf, index);
        for level in 0.. {
            if self.levels.len() == level {
                self.levels.push(Vec::new());
            }
            self.levels[level].push(hash);
            if at % 2 == 0 {
                break;
            }
            hash = node(&self.levels[level][at - 1], &hash);
            at /= 2;
        }
        index
    }

    /// The root of the first `size` leaves, `None` when it holds fewer.
    #[must_use]
    pub fn root(&self, size: usize) -> Option<[u8; 32]> {
        match size {
            0 => Some(hash(&[])),
            _ => (size <= self.size()).then(|| self.subtree(0, size)),
        }
    }

    /// The proof that leaf `index` is among the first `size`, `None` when it is not.
    #[must_use]
    pub fn inclusion(&self, index: usize, size: usize) -> Option<Vec<[u8; 32]>> {
        if index >= size || size > self.size() {
            return None;
        }
        let (mut path, mut start, mut n) = (Vec::new(), 0, size);
        while n > 1 {
            let k = split(n);
            if index - start < k {
                path.push(self.subtree(start + k, n - k));
                n = k;
            } else {
                path.push(self.subtree(start, k));
                start += k;
                n -= k;
            }
        }
        path.reverse();
        Some(path)
    }

    /// The proof that the first `to` leaves extend the first `from`, `None` when it cannot be given. It is empty when
    /// both are the same or `from` is 0.
    #[must_use]
    pub fn consistency(&self, from: usize, to: usize) -> Option<Vec<[u8; 32]>> {
        if from > to || to > self.size() {
            return None;
        }
        let mut path = Vec::new();
        if from == 0 || from == to {
            return Some(path);
        }
        // RFC 9162's SUBPROOF, whose `complete` tells whether the verifier already has this subtree's root
        let (mut m, mut start, mut n, mut complete) = (from, 0, to, true);
        while m < n {
            let k = split(n);
            if m <= k {
                path.push(self.subtree(start + k, n - k));
                n = k;
            } else {
                path.push(self.subtree(start, k));
                start += k;
                m -= k;
                n -= k;
                complete = false;
            }
        }
        if !complete {
            path.push(self.subtree(start, n));
        }
        path.reverse();
        Some(path)
    }

    fn subtree(&self, start: usize, n: usize) -> [u8; 32] {
        if n.is_power_of_two() {
            let level = n.trailing_zeros() as usize;
            return self.levels[level][start >> level];
        }
        let k = split(n);
        node(&self.subtree(start, k), &self.subtree(start + k, n - k))
    }
}

/// The largest power of two below `n`.
fn split(n: usize) -> usize {
    1 << (n - 1).ilog2()
}

/// The hash of a map's empty subtree.
const EMPTY: [u8; 32] = [0; 32];

/// The sparse Merkle map a server keeps of its accounts' log heads. A subtree of one entry is that entry's leaf.
#[derive(Debug, Clone, Default)]
pub struct SparseMerkleMap {
    root: MapNode,
    size: usize,
}

#[derive(Debug, Clone, Default)]
enum MapNode {
    #[default]
    Empty,
    Leaf {
        key: [u8; 32],
        value: [u8; 32],
        hash: [u8; 32],
    },
    Branch {
        children: Box<[MapNode; 2]>,
        hash: [u8; 32],
    },
}

impl MapNode {
    fn leaf(key: [u8; 32], value: [u8; 32]) -> Self {
        Self::Leaf {
            key,
            value,
            hash: map_leaf(&key, &value),
        }
    }

    fn hash(&self) -> [u8; 32] {
        match self {
            Self::Empty => EMPTY,
            Self::Leaf { hash, .. } | Self::Branch { hash, .. } => *hash,
        }
    }

    fn insert(self, depth: usize, key: [u8; 32], value: [u8; 32]) -> Self {
        let mut children = match self {
            Self::Empty => return Self::leaf(key, value),
            Self::Leaf { key: other, .. } if other == key => return Self::leaf(key, value),
            Self::Leaf { key: other, .. } => {
                let mut children = Box::new([Self::Empty, Self::Empty]);
                children[bit(&other, depth) as usize] = self;
                children
            }
            Self::Branch { children, .. } => children,
        };
        let side = &mut children[bit(&key, depth) as usize];
        *side = std::mem::take(side).insert(depth + 1, key, value);
        Self::branch(children)
    }

    fn branch(children: Box<[Self; 2]>) -> Self {
        let hash = node(&children[0].hash(), &children[1].hash());
        Self::Branch { children, hash }
    }

    fn remove(self, depth: usize, key: &[u8; 32]) -> Self {
        let Self::Branch { mut children, .. } = self else {
            return match self {
                Self::Leaf { key: held, .. } if held == *key => Self::Empty,
                other => other,
            };
        };
        let side = &mut children[bit(key, depth) as usize];
        *side = std::mem::take(side).remove(depth + 1, key);
        // a subtree of one entry is that entry's leaf, and one of none is empty
        match &mut *children {
            [Self::Empty, only @ (Self::Leaf { .. } | Self::Empty)]
            | [only @ Self::Leaf { .. }, Self::Empty] => std::mem::take(only),
            _ => Self::branch(children),
        }
    }
}

impl SparseMerkleMap {
    /// An empty map.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many entries it holds.
    #[must_use]
    pub fn size(&self) -> usize {
        self.size
    }

    /// The root, 32 zero bytes when empty.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        self.root.hash()
    }

    /// Sets the value of a key ([`key`], [`value`]).
    pub fn put(&mut self, key: [u8; 32], value: [u8; 32]) {
        if self.get(&key).is_none() {
            self.size += 1;
        }
        self.root = std::mem::take(&mut self.root).insert(0, key, value);
    }

    /// Removes a key, as for an erased account. Returns whether it was there.
    pub fn remove(&mut self, key: &[u8; 32]) -> bool {
        let held = self.get(key).is_some();
        if held {
            self.size -= 1;
            self.root = std::mem::take(&mut self.root).remove(0, key);
        }
        held
    }

    /// The value of a key.
    #[must_use]
    pub fn get(&self, key: &[u8; 32]) -> Option<[u8; 32]> {
        self.walk(key).0
    }

    /// The proof of a key's value, its siblings from the root down; `None` without the key.
    #[must_use]
    pub fn prove(&self, key: &[u8; 32]) -> Option<Vec<[u8; 32]>> {
        let (value, siblings) = self.walk(key);
        value.map(|_| siblings)
    }

    fn walk(&self, key: &[u8; 32]) -> (Option<[u8; 32]>, Vec<[u8; 32]>) {
        let (mut at, mut siblings) = (&self.root, Vec::new());
        while let MapNode::Branch { children, .. } = at {
            let side = bit(key, siblings.len()) as usize;
            siblings.push(children[1 - side].hash());
            at = &children[side];
        }
        match at {
            MapNode::Leaf {
                key: found, value, ..
            } if found == key => (Some(*value), siblings),
            _ => (None, siblings),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logs_prove_every_leaf_and_every_earlier_size() {
        let mut log = MerkleLog::new();
        assert_eq!(log.root(0), Some(hash(&[])));
        let leaves: Vec<[u8; 32]> = (0..70u8).map(|i| leaf_hash(&[i])).collect();
        for (i, leaf) in leaves.iter().enumerate() {
            assert_eq!(log.append(*leaf), i);
        }
        for size in 1..=leaves.len() {
            let root = log.root(size).unwrap();
            for (i, leaf) in leaves[..size].iter().enumerate() {
                let path = log.inclusion(i, size).unwrap();
                assert!(
                    verify_inclusion(leaf, i as i64, size as i64, &root, &path),
                    "{i} of {size}"
                );
                assert!(!verify_inclusion(
                    &EMPTY,
                    i as i64,
                    size as i64,
                    &root,
                    &path
                ));
            }
            for from in 1..=size {
                let proof = log.consistency(from, size).unwrap();
                let earlier = log.root(from).unwrap();
                assert!(
                    verify_consistency(from as i64, size as i64, &earlier, &root, &proof),
                    "{from} to {size}"
                );
                assert!(!verify_consistency(
                    from as i64,
                    size as i64,
                    &EMPTY,
                    &root,
                    &proof
                ));
            }
        }
        assert!(
            log.root(71).is_none()
                && log.inclusion(3, 3).is_none()
                && log.inclusion(0, 71).is_none()
        );
        assert!(log.consistency(5, 4).is_none() && log.consistency(5, 71).is_none());
    }

    #[test]
    fn maps_prove_every_entry() {
        let mut map = SparseMerkleMap::new();
        assert_eq!(map.root(), EMPTY);
        let mut keys: Vec<[u8; 32]> = (0..100u8).map(|i| hash(&[i])).collect();
        // keys that share all but their last bit, the deepest a map goes
        keys.extend([[7; 32], {
            let mut k = [7; 32];
            k[31] = 6;
            k
        }]);
        for k in &keys {
            map.put(*k, hash(k));
        }
        map.put(keys[0], [1; 32]);
        assert_eq!((map.size(), map.get(&keys[0])), (keys.len(), Some([1; 32])));
        for k in &keys {
            let (value, proof) = (map.get(k).unwrap(), map.prove(k).unwrap());
            assert!(verify_map(&map.root(), k, &value, &proof));
            assert!(!verify_map(&map.root(), k, &[2; 32], &proof));
        }
        assert!(map.prove(&[9; 32]).is_none());
        // the root does not depend on the order of insertion
        let mut other = SparseMerkleMap::new();
        for k in keys.iter().rev() {
            other.put(*k, map.get(k).unwrap());
        }
        assert_eq!(other.root(), map.root());
        // and removing entries leaves the map that never had them
        let mut fewer = SparseMerkleMap::new();
        for k in &keys[..60] {
            fewer.put(*k, map.get(k).unwrap());
        }
        for k in &keys[60..] {
            assert!(map.remove(k) && !map.remove(k));
        }
        assert_eq!((map.root(), map.size()), (fewer.root(), 60));
    }

    #[test]
    fn maps_follow_the_spec() {
        // Specification test vectors
        let seq = |from: u8| -> [u8; 32] { std::array::from_fn(|i| from + i as u8) };
        let mut map = SparseMerkleMap::new();
        map.put(seq(0), seq(64));
        assert_eq!(
            hex::encode(map.root()),
            "53994689c182a5194d7454dd58882ff6a2d189ed46b6fd51db106d11e59836c0"
        );
        assert_eq!(map.prove(&seq(0)), Some(vec![]));
        map.put(seq(32), seq(96));
        assert_eq!(
            hex::encode(map.root()),
            "c194149eab0ed91421da3b2d5e2319b1712173c3c9b90c0c5bd4ce9eccc901cb"
        );
        let proof = map.prove(&seq(0)).unwrap();
        assert_eq!(proof[..2], [EMPTY, EMPTY]);
        assert_eq!(
            hex::encode(proof[2]),
            "5e3887940dca922ce651df4b3cf91a5b5d61bea3da6f9bc9075add68613dd590"
        );
    }

    const NONE: [[u8; 32]; 0] = [];

    #[test]
    fn a_single_entry_map_is_its_leaf() {
        let (k, v) = ([7u8; 32], [9u8; 32]);
        let root = map_leaf(&k, &v);
        assert!(verify_map(&root, &k, &v, &NONE));
        assert!(!verify_map(&root, &k, &[8u8; 32], &NONE));
        // two keys differing in the first bit: each leaf's sibling is the other leaf
        let (mut k2, v2) = ([7u8; 32], [1u8; 32]);
        k2[0] |= 0x80;
        let root = node(&map_leaf(&k, &v), &map_leaf(&k2, &v2));
        assert!(verify_map(&root, &k, &v, &[map_leaf(&k2, &v2)]));
        assert!(verify_map(&root, &k2, &v2, &[map_leaf(&k, &v)]));
    }

    #[test]
    fn small_logs_prove_inclusion_and_consistency() {
        let leaves: Vec<[u8; 32]> = (0..3u8).map(|i| leaf_hash(&[i])).collect();
        let root2 = node(&leaves[0], &leaves[1]);
        let root3 = node(&root2, &leaves[2]);
        assert!(verify_inclusion(&leaves[0], 0, 1, &leaves[0], &NONE));
        assert!(verify_inclusion(&leaves[2], 2, 3, &root3, &[root2]));
        assert!(verify_inclusion(
            &leaves[1],
            1,
            3,
            &root3,
            &[leaves[0], leaves[2]]
        ));
        assert!(!verify_inclusion(
            &leaves[1],
            1,
            3,
            &root3,
            &[leaves[2], leaves[0]]
        ));
        // 2 is a power of two, so its root starts the path
        assert!(verify_consistency(2, 3, &root2, &root3, &[leaves[2]]));
        assert!(!verify_consistency(2, 3, &leaves[0], &root3, &[leaves[2]]));
        assert!(verify_consistency(3, 3, &root3, &root3, &NONE));
    }
}

#include "MurmurSession.h"
#if defined(MURMUR_ENCRYPT)
#include "vendor/SHA256.h"
#include "vendor/Crypto.h"
#include <string.h>

namespace {
const uint8_t version = 2;
const char authDomain[] = "MurmurLRS/session-auth/v2";
const char upDomain[] = "MurmurLRS/session-key/v2/uplink";
const char downDomain[] = "MurmurLRS/session-key/v2/downlink";
// Message layout: version, type, exchange (TX public key, RX public key, reply
// number), tag.
const size_t kTx = 2, kTag = 70;

bool equal(const uint8_t *a, const uint8_t *b, size_t length)
{
    return secure_compare(a, b, length);
}

bool zero(const uint8_t *p, size_t length)
{
    uint8_t value = 0;
    for (size_t i = 0; i < length; ++i) value |= p[i];
    return value == 0;
}

void swapBytes(uint8_t *a, uint8_t *b, size_t length)
{
    for (size_t i = 0; i < length; ++i) {
        const uint8_t t = a[i];
        a[i] = b[i];
        b[i] = t;
    }
}

// The field arithmetic leaves limbs of its last values, at the end of a shared
// secret the secret itself, in the stack frames it used below the caller. Once
// a computation ends, overwrite more stack than its deepest call chain uses.
__attribute__((noinline)) void scrubStack()
{
    uint32_t area[256];
    volatile uint32_t *words = area;
    for (size_t i = 0; i < 256; ++i) words[i] = 0;
}

void tag(const uint8_t key[16], const uint8_t message[kTag], uint8_t out[16])
{
    SHA256 hash;
    hash.resetHMAC(key, 16);
    hash.update(authDomain, sizeof(authDomain) - 1);
    hash.update(message, kTag);
    hash.finalizeHMAC(key, 16, out, 16);
}
}

void murmur_hkdf_sha256_32(const uint8_t *salt, size_t saltLength,
                          const uint8_t *ikm, size_t ikmLength,
                          const uint8_t *info, size_t infoLength, uint8_t out[32])
{
    SHA256 hash;
    uint8_t prk[32];
    const uint8_t zeroSalt[32] = {};
    if (!saltLength) {
        salt = zeroSalt;
        saltLength = sizeof(zeroSalt);
    }
    hash.resetHMAC(salt, saltLength);
    hash.update(ikm, ikmLength);
    hash.finalizeHMAC(salt, saltLength, prk, sizeof(prk));
    hash.resetHMAC(prk, sizeof(prk));
    hash.update(info, infoLength);
    const uint8_t block = 1;
    hash.update(&block, 1);
    hash.finalizeHMAC(prk, sizeof(prk), out, 32);
    clean(prk);
}

MurmurSession::MurmurSession(bool isTx, const uint8_t master[16], Random random, void *context)
    : isTx_(isTx), active_(false), haveSpare_(false), phase_(Idle),
      pair_(NoPair), job_(NoJob), haveShared_(false), finish_(false), failed_(false),
      noEntropy_(false), random_(random), randomContext_(context)
{
    memcpy(master_, master, 16);
    memset(pending_, 0, sizeof(pending_));
    memset(completed_, 0, sizeof(completed_));
    memset(spare_, 0, sizeof(spare_));
    memset(secret_, 0, sizeof(secret_));
    memset(public_, 0, sizeof(public_));
    memset(peer_, 0, sizeof(peer_));
    memset(shared_, 0, sizeof(shared_));
    memset(uplink_, 0, sizeof(uplink_));
    memset(downlink_, 0, sizeof(downlink_));
}

MurmurSession::~MurmurSession()
{
    clean(master_); clean(pending_); clean(completed_);
    clean(spare_); clean(secret_); clean(public_); clean(peer_); clean(shared_);
    clean(uplink_); clean(downlink_);
}

bool MurmurSession::fresh(uint8_t out[16])
{
    if (!random_ || !random_(randomContext_, out) || zero(out, 16)) {
        clean(out, 16);
        return false;
    }
    return true;
}

// Draws a new secret and starts computing its public key, the base point times
// the secret. Without entropy, no new attempt until start() or a new HELLO.
// Two equal halves mean a stuck RNG. No copy of the output is kept to compare
// with later draws: it would be part of a secret that must not outlive its exchange.
// work() compares the public key with the last session's instead.
bool MurmurSession::beginPair()
{
    if (!fresh(secret_) || !fresh(secret_ + 16) || equal(secret_, secret_ + 16, 16)) {
        clean(secret_);
        noEntropy_ = true;
        return false;
    }
    noEntropy_ = false;
    replies_ = 0;
    x25519_.begin(secret_, MurmurX25519::basePoint);
    job_ = PairJob;
    return true;
}

// The next key pair is computed ahead of need: the RX answers HELLO with it, the
// TX starts its next exchange with it. A TX pair in use by an exchange stays.
bool MurmurSession::wantPair() const
{
    return pair_ == NoPair && job_ == NoJob && !noEntropy_;
}

bool MurmurSession::busy() const
{
    return job_ != NoJob || wantPair();
}

// Starts X25519(secret_, peer), dropping any other shared secret or computation.
void MurmurSession::beginShared(const uint8_t peer[32])
{
    memcpy(peer_, peer, 32);
    clean(shared_);
    haveShared_ = finish_ = failed_ = false;
    x25519_.begin(secret_, peer_);
    job_ = SharedJob;
}

// RX: start on the shared secret of the exchange just answered, so that it is
// ready when its CONFIRM arrives. A confirmed exchange keeps the computation, so
// replayed HELLOs cannot hold off the exchange the TX is completing.
void MurmurSession::speculate(const uint8_t txPublic[32])
{
    if (finish_ || ((job_ == SharedJob || haveShared_ || failed_) && equal(peer_, txPublic, 32)))
        return;
    beginShared(txPublic);
}

// TX: leave the pending exchange. Its key pair is never used again.
void MurmurSession::dropExchange()
{
    if (pair_ == PairInUse) {
        clean(secret_);
        clean(public_);
        pair_ = NoPair;
    }
    if (job_ == SharedJob) {
        x25519_.wipe();
        job_ = NoJob;
    }
    clean(shared_);
    haveShared_ = finish_ = failed_ = false;
    phase_ = active_ ? Established : Idle;
}

void MurmurSession::swapSpare()
{
    swapBytes(pending_, spare_, kExchange);
    const uint32_t at = pendingAt_;
    pendingAt_ = spareAt_;
    spareAt_ = at;
}

void MurmurSession::message(Type type, const uint8_t exchange[kExchange], uint8_t out[MessageSize]) const
{
    out[0] = version;
    out[1] = type;
    memcpy(out + kTx, exchange, kExchange);
    tag(master_, out, out + kTag);
}

uint8_t MurmurSession::start(uint8_t out[MessageSize])
{
    if (!isTx_) return Ignored;
    if (pair_ != PairReady) {
        // Each exchange has its own key pair: compute one first, in work().
        dropExchange();
        if (job_ == PairJob) return Busy;
        return beginPair() ? Busy : EntropyFailed;
    }
    pair_ = PairInUse;
    memcpy(pending_, public_, 32);
    memset(pending_ + 32, 0, kExchange - 32);
    phase_ = HelloSent;
    message(Hello, pending_, out);
    return Send;
}

void MurmurSession::cancel()
{
    if (isTx_) dropExchange();
}

bool MurmurSession::retry(uint8_t out[MessageSize]) const
{
    if (phase_ == HelloSent) message(Hello, pending_, out);
    else if (phase_ == ReplySent) message(Reply, pending_, out);
    else if (phase_ == ConfirmSent) message(Confirm, pending_, out);
    else return false;
    return true;
}

// Both sides have proven this exchange, which is pending_. It activates once the
// shared secret is computed: now, or when work() finishes it. Until then pending_
// stays as it is: no HELLO or other CONFIRM can take its place (see receive()).
uint8_t MurmurSession::complete(const uint8_t exchange[kExchange], uint8_t out[MessageSize])
{
    const uint8_t *peer = isTx_ ? exchange + 32 : exchange;
    if (!equal(peer_, peer, 32) || (job_ != SharedJob && !haveShared_ && !failed_))
        beginShared(peer);
    if (failed_) return Ignored;
    if (haveShared_) return activate(exchange, out);
    finish_ = true;
    return Busy;
}

uint8_t MurmurSession::activate(const uint8_t exchange[kExchange], uint8_t out[MessageSize])
{
    // Keys come from the X25519 shared secret and the PSK together, salted with
    // the whole exchange: both public keys and the reply number.
    uint8_t ikm[48], key[32];
    memcpy(ikm, shared_, 32);
    memcpy(ikm + 32, master_, 16);
    murmur_hkdf_sha256_32(exchange, kExchange, ikm, sizeof(ikm),
        reinterpret_cast<const uint8_t *>(upDomain), sizeof(upDomain) - 1, key);
    memcpy(uplink_, key, 16);
    murmur_hkdf_sha256_32(exchange, kExchange, ikm, sizeof(ikm),
        reinterpret_cast<const uint8_t *>(downDomain), sizeof(downDomain) - 1, key);
    memcpy(downlink_, key, 16);
    clean(key);
    clean(ikm);
    memmove(completed_, exchange, kExchange);
    // Forward secrecy: nothing that could derive these keys again outlives the
    // exchange. The next key pair is computed fresh.
    clean(secret_); clean(public_); clean(peer_); clean(shared_);
    pair_ = NoPair;
    haveShared_ = finish_ = failed_ = false;
    if (job_ != NoJob) {
        x25519_.wipe();
        job_ = NoJob;
    }
    active_ = true;
    phase_ = Established;
    haveSpare_ = false;
    if (isTx_) return Activated;
    message(Ready, completed_, out);
    return Send | Activated;
}

bool MurmurSession::getKeys(uint8_t uplink[16], uint8_t downlink[16]) const
{
    if (!active_) return false;
    memcpy(uplink, uplink_, 16);
    memcpy(downlink, downlink_, 16);
    return true;
}

bool MurmurSession::isCurrentReady(const uint8_t in[MessageSize]) const
{
    if (!active_) return false;
    uint8_t ready[MessageSize];
    message(Ready, completed_, ready);
    return equal(ready + kTag, in + kTag, 16);
}

uint8_t MurmurSession::work(uint16_t ops, uint8_t out[MessageSize])
{
    if (job_ == NoJob && !(wantPair() && beginPair())) return Ignored;
    while (ops && !x25519_.done()) {
        const uint8_t cost = x25519_.step();
        ops = cost < ops ? ops - cost : 0;
    }
    if (!x25519_.done()) return Ignored;
    const Job job = job_;
    job_ = NoJob;
    if (job == PairJob) {
        x25519_.result(public_); // never zero: the base point has prime order
        x25519_.wipe();
        scrubStack();
        if (equal(public_, completed_ + (isTx_ ? 0 : 32), 32)) {
            // The last session's key pair again: the generator repeats itself.
            clean(secret_);
            clean(public_);
            noEntropy_ = true;
            return EntropyFailed;
        }
        pair_ = PairReady;
        return Ignored;
    }
    haveShared_ = x25519_.result(shared_);
    x25519_.wipe();
    scrubStack();
    if (!haveShared_) {
        // A low-order peer key (only a PSK holder can send one): no exchange with it.
        clean(shared_);
        failed_ = true;
        finish_ = false;
        return Ignored;
    }
    if (!finish_) return Ignored;
    return activate(pending_, out);
}

uint8_t MurmurSession::receive(const uint8_t *in, size_t length, uint8_t out[MessageSize])
{
    if (length != MessageSize || in[0] != version) return Ignored;
    const uint8_t type = in[1];
    if (isTx_ ? (type != Reply && type != Ready) : (type != Hello && type != Confirm))
        return Ignored;
    uint8_t expected[16];
    tag(master_, in, expected);
    bool valid = equal(expected, in + kTag, 16);
    clean(expected);
    if (!valid) return Ignored;
    const uint8_t *transcript = in + kTx;
    if (zero(transcript, 32)) return Ignored;

    if (!isTx_ && type == Hello) {
        if (!zero(transcript + 32, kExchange - 32)) return Ignored;
        if (active_ && equal(transcript, completed_, 32)) return Ignored;
        // A confirmed exchange is completing (its shared secret is being computed):
        // it keeps its place. The TX that confirmed it sends no HELLO meanwhile.
        if (finish_) return Ignored;
        if (phase_ == ReplySent && equal(transcript, pending_, 32)) {
            speculate(pending_);
            message(Reply, pending_, out);
            return Send;
        }
        // An older HELLO arriving between the TX's retransmissions must not cost the
        // exchange it displaces: keep that one, answer it again with the same
        // public key when its HELLO returns, and let its CONFIRM still complete it.
        if (phase_ == ReplySent && spareFresh() && equal(transcript, spare_, 32)) {
            swapSpare();
            speculate(pending_);
            message(Reply, pending_, out);
            return Send;
        }
        // A new exchange. Every HELLO gets the same key pair until an exchange
        // completes, and a new reply number. Until the pair is computed, the TX's
        // repeats wait for it.
        if (pair_ != PairReady) {
            if (job_ == NoJob && !beginPair()) return EntropyFailed;
            return Busy;
        }
        // A number may never repeat under one key pair. 2^32 answers without one
        // completed exchange cannot happen in practice; refuse rather than wrap.
        if (replies_ == 0xFFFFFFFFu) return Ignored;
        if (phase_ == ReplySent) {
            memcpy(spare_, pending_, kExchange);
            spareAt_ = pendingAt_;
            haveSpare_ = true;
        }
        pendingAt_ = now_;
        ++replies_;
        memcpy(pending_, transcript, 32);
        memcpy(pending_ + 32, public_, 32);
        for (unsigned i = 0; i < 4; ++i) pending_[64 + i] = replies_ >> (8 * i);
        phase_ = ReplySent;
        speculate(pending_);
        message(Reply, pending_, out);
        return Send;
    }

    if (zero(transcript + 32, 32)) return Ignored;
    if (isTx_ && type == Reply) {
        if (phase_ == ConfirmSent && equal(transcript, pending_, kExchange)) {
            message(Confirm, pending_, out);
            return Send;
        }
        if (phase_ != HelloSent || !equal(transcript, pending_, 32)) return Ignored;
        memcpy(pending_ + 32, transcript + 32, kExchange - 32);
        phase_ = ConfirmSent;
        beginShared(pending_ + 32);
        message(Confirm, pending_, out);
        return Send;
    }

    if (!isTx_ && type == Confirm) {
        // An old confirmation may help a peer recover a lost READY, but MUST
        // NOT reinstall keys, reset counters, or replace a newer pending HELLO.
        if (active_ && equal(transcript, completed_, kExchange)) {
            message(Ready, completed_, out);
            return Send;
        }
        if (phase_ != ReplySent) return Ignored;
        // While a confirmed exchange completes, no other exchange takes its place.
        if (finish_) return equal(transcript, pending_, kExchange) ? Busy : Ignored;
        if (spareFresh() && equal(transcript, spare_, kExchange)) swapSpare();
        if (!equal(transcript, pending_, kExchange)) return Ignored;
        return complete(pending_, out);
    }

    if (isTx_ && type == Ready && phase_ == ConfirmSent && equal(transcript, pending_, kExchange))
        return complete(pending_, out);
    return Ignored;
}

uint8_t MurmurSession::receiveFramed(const uint8_t in[MessageSize], uint8_t out[MessageSize])
{
    // The tag still covers the whole transcript, so a filled-in public key that
    // the sender did not use fails exactly as a wrong one on the wire would.
    uint8_t full[MessageSize];
    memcpy(full, in, MessageSize);
    uint8_t result;
    if (in[1] == Reply) {
        memcpy(full + kTx, pending_, 32);
        result = receive(full, MessageSize, out);
    } else if (in[1] == Confirm || in[1] == Ready) {
        memcpy(full + kTx, pending_, kExchange);
        result = receive(full, MessageSize, out);
        // A repeated CONFIRM for the active session re-sends READY.
        if (result == Ignored && active_ && !equal(pending_, completed_, kExchange)) {
            memcpy(full + kTx, completed_, kExchange);
            result = receive(full, MessageSize, out);
        }
        // A CONFIRM for the exchange an old HELLO displaced.
        if (result == Ignored && !isTx_ && spareFresh() && in[1] == Confirm) {
            memcpy(full + kTx, spare_, kExchange);
            result = receive(full, MessageSize, out);
        }
    } else {
        result = receive(full, MessageSize, out);
    }
    clean(full);
    return result;
}

uint8_t MurmurSessionAssembler::pack(const uint8_t message[MurmurSession::MessageSize], uint8_t wire[WireSize])
{
    memset(wire, 0, WireSize);
    memcpy(wire, message, 2);
    switch (message[1]) {
    case 1: // HELLO: TX public key, tag (the RX public key and number are zero)
        memcpy(wire + 2, message + 2, 32);
        memcpy(wire + 34, message + 70, 16);
        return 10;
    case 2: // REPLY: RX public key, reply number, tag (the TX knows its own key)
        memcpy(wire + 2, message + 34, 52);
        return 11;
    case 3: case 4: // CONFIRM, READY: tag only (both sides know the exchange)
        memcpy(wire + 2, message + 70, 16);
        return 4;
    default: // not a handshake message: its first 50 bytes
        memcpy(wire + 2, message + 2, 48);
        return 10;
    }
}

void MurmurSessionAssembler::unpack(const uint8_t wire[WireSize], uint8_t message[MurmurSession::MessageSize])
{
    memset(message, 0, MurmurSession::MessageSize);
    memcpy(message, wire, 2);
    switch (wire[1]) {
    case 1: memcpy(message + 2, wire + 2, 32); memcpy(message + 70, wire + 34, 16); break;
    case 2: memcpy(message + 34, wire + 2, 52); break;
    case 3: case 4: memcpy(message + 70, wire + 2, 16); break;
    default: memcpy(message + 2, wire + 2, 48); break;
    }
}

uint8_t MurmurSessionAssembler::fragments(uint8_t type)
{
    return type == 3 || type == 4 ? 4 : type == 2 ? 11 : 10;
}

uint8_t MurmurSessionAssembler::transferId(const uint8_t wire[WireSize])
{
    // The tag follows the version and type bytes in CONFIRM and READY, the TX
    // public key in HELLO, and the RX public key and number in REPLY. The RX sends
    // the same public key in every REPLY until an exchange completes, so the key
    // cannot give the ID.
    const uint8_t type = wire[1];
    return wire[type == 3 || type == 4 ? 2 : type == 2 ? 38 : 34] & 15;
}

MurmurSessionAssembler::MurmurSessionAssembler()
{
    memset(slots_, 0, sizeof(slots_));
}

MurmurSessionFrames::MurmurSessionFrames()
    : sendId_(0), cursor_(0), count_(10), pass_(0),
      haveOutgoing_(false), sending_(false)
{
    memset(outgoing_, 0, sizeof(outgoing_));
}

void MurmurSessionFrames::queue(const uint8_t message[MurmurSession::MessageSize])
{
    uint8_t wire[WireSize];
    const uint8_t count = pack(message, wire);
    // Preserve partial delivery across retransmissions, including ID wrap.
    if (!haveOutgoing_ || memcmp(outgoing_, wire, sizeof(outgoing_))) {
        memcpy(outgoing_, wire, sizeof(outgoing_));
        count_ = count;
        sendId_ = (sendId_ + 1) & 15;
        cursor_ = pass_ = 0;
    }
    haveOutgoing_ = sending_ = true;
}

bool MurmurSessionFrames::next(uint8_t out[FrameSize])
{
    if (!sending_) return false;
    // Each pass starts one fragment later, as MurmurLink does, so loss that
    // repeats with the pass length cannot hit the same fragment every time.
    const uint8_t index = (cursor_ + pass_) % count_;
    out[0] = (sendId_ << 4) | index;
    memcpy(out + 1, outgoing_ + index * 5, 5);
    if (++cursor_ == count_) {
        cursor_ = 0;
        ++pass_;
        sending_ = false;
    }
    return true;
}

bool MurmurSessionAssembler::matchesFragment(const uint8_t frame[FrameSize]) const
{
    const uint8_t index = frame[0] & 15;
    if (index >= 11) return false;
    for (const Slot &slot : slots_)
        if (slot.id == (frame[0] >> 4) && (slot.have & (1u << index)))
            return memcmp(slot.data + index * 5, frame + 1, 5) == 0;
    return false;
}

uint8_t MurmurSessionAssembler::stepsToCompleteReply(uint8_t frame0) const
{
    const uint8_t id = frame0 >> 4, last = frame0 & 15;
    if (last >= 11) return 0xFF;
    for (const Slot &slot : slots_) {
        if (slot.id != id || !(slot.votes || slot.have) || slot.used) continue;
        if ((slot.have & 1u) && slot.data[1] != 2) return 0xFF;
        const uint16_t fresh = slot.fresh & 0x7FFu;
        if (__builtin_popcount(fresh) < 5) return 0xFF;
        const uint16_t missing = 0x7FFu & ~fresh;
        for (uint8_t step = 10; step >= 1; --step)
            if (missing & (1u << ((last + step) % 11))) return step;
        return 0;
    }
    return 0xFF;
}

bool MurmurSessionAssembler::receive(const uint8_t *frame, size_t length,
                                     uint8_t out[MurmurSession::MessageSize])
{
    if (length != FrameSize) return false;
    const uint8_t id = frame[0] >> 4;
    const uint8_t index = frame[0] & 15;
    if (index >= 11) return false;
    // Frames of other messages (stale ones, or noise that passed the CRC) must not
    // wipe the one in progress. Assemble two at once, each holding up to kVotes votes.
    // A frame for a third ID takes a free slot, or takes a vote from both: the message
    // the sender is repeating keeps its slot, a stale one frees it within kVotes
    // frames. A slot out of votes keeps its fragments until another message claims it.
    Slot *found = nullptr;
    for (Slot &s : slots_) if (s.id == id && (s.votes || s.have)) found = &s;
    // Another copy under the ID of a message the session used: a new message that
    // drew the same ID. Start over rather than outvote the old one.
    const uint16_t bit = static_cast<uint16_t>(1) << index;
    if (found && found->used && (found->have & bit) && memcmp(found->data + index * 5, frame + 1, 5))
        found->have = found->fresh = 0, found->used = false;
    if (!found) {
        // Take an empty slot, else one whose message the session used, else the one
        // out of votes with the fewest fragments.
        for (Slot &s : slots_) if (!found && !s.votes && !s.have) found = &s;
        for (Slot &s : slots_) if (!found && s.used) found = &s;
        if (!found)
            for (Slot &s : slots_)
                if (!s.votes && (!found || __builtin_popcount(s.have) < __builtin_popcount(found->have)))
                    found = &s;
        if (!found) {
            for (Slot &s : slots_) --s.votes;
            return false;
        }
        found->id = id;
        found->have = found->fresh = 0;
        found->votes = 0;
        found->used = false;
    }
    if (found->votes < kVotes) ++found->votes;
    Slot &slot = *found;
    uint8_t *chunk = slot.data + index * 5, *alt = slot.alt + index * 5;
    int8_t &balance = slot.balance[index];
    if (!(slot.have & bit)) {
        memcpy(chunk, frame + 1, 5);
        memcpy(alt, frame + 1, 5);
        balance = 1;
        slot.have |= bit;
    } else if (!memcmp(chunk, frame + 1, 5)) {
        if (balance < 2) ++balance;
    } else {
        // Two copies under one ID: an older message with the ID of the current one,
        // or a new message that drew the same ID. Use the copy heard more often
        // lately, so neither can corrupt the other on every pass.
        if (memcmp(alt, frame + 1, 5)) memcpy(alt, frame + 1, 5);
        if (--balance <= 0) {
            uint8_t t[5];
            memcpy(t, chunk, 5); memcpy(chunk, alt, 5); memcpy(alt, t, 5);
            balance = 1;
        }
    }
    slot.fresh |= bit;
    // Fragment 0 carries the type, which sets the fragment count.
    const uint16_t all = (1u << fragments(slot.data[1])) - 1;
    if ((slot.fresh & all) != all || (slot.have & all) != all) return false;
    unpack(slot.data, out);
    slot.fresh = 0;
    last_ = static_cast<uint8_t>(&slot - slots_);
    return true;
}

void MurmurSessionAssembler::used()
{
    if (last_ < 2) slots_[last_].used = true;
}
#endif

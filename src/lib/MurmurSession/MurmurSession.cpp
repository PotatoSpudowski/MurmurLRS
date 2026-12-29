#include "MurmurSession.h"
#if defined(MURMUR_ENCRYPT)
#include "vendor/SHA256.h"
#include "vendor/Crypto.h"
#include <string.h>

namespace {
const uint8_t version = 1;
const char authDomain[] = "MurmurLRS/session-auth/v1";
const char upDomain[] = "MurmurLRS/session-key/v1/uplink";
const char downDomain[] = "MurmurLRS/session-key/v1/downlink";
const char maskDomain[] = "MurmurLRS/session-key/v1/mask";
const char receiverDomain[] = "MurmurLRS/receiver/v1";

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

void swap32(uint8_t a[32], uint8_t b[32])
{
    for (size_t i = 0; i < 32; ++i) {
        const uint8_t t = a[i];
        a[i] = b[i];
        b[i] = t;
    }
}

// An RX challenge is 94 random bits, two that say whether the RX has no keys at all and whether it has met another
// RX, and the RX's ID in the last four bytes. A HELLO for one RX has the short ID in the same place, and zeros
// around it.
void putReceiver(uint8_t challenge[16], uint32_t id)
{
    for (size_t i = 0; i < 4; ++i) challenge[12 + i] = id >> 8 * i;
}

uint32_t getReceiver(const uint8_t challenge[16])
{
    uint32_t id = 0;
    for (size_t i = 0; i < 4; ++i) id |= static_cast<uint32_t>(challenge[12 + i]) << 8 * i;
    return id;
}

void tag(const uint8_t key[16], const uint8_t message[MurmurSession::MessageSize], uint8_t out[16])
{
    SHA256 hash;
    hash.resetHMAC(key, 16);
    hash.update(authDomain, sizeof(authDomain) - 1);
    hash.update(message, 34);
    if (message[1] == 3 || message[1] == 5) hash.update(message + 50, MurmurSession::GrantSize); // CONFIRM, GRANT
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

MurmurSession::MurmurSession(bool isTx, const uint8_t master[16], Random random, void *context, uint32_t receiver)
    : isTx_(isTx), active_(false), haveNonce_(false), haveSpare_(false), phase_(Idle),
      receiver_(receiver), random_(random), randomContext_(context)
{
    memcpy(master_, master, 16);
    memset(lastNonce_, 0, sizeof(lastNonce_));
    memset(pending_, 0, sizeof(pending_));
    memset(completed_, 0, sizeof(completed_));
    memset(spare_, 0, sizeof(spare_));
    memset(uplink_, 0, sizeof(uplink_));
    memset(downlink_, 0, sizeof(downlink_));
    memset(grant_, 0, sizeof(grant_));
}

MurmurSession::~MurmurSession()
{
    clean(master_); clean(lastNonce_); clean(pending_); clean(completed_);
    clean(spare_); clean(uplink_); clean(downlink_); clean(grant_);
}

uint32_t MurmurSession::receiverId(const uint8_t master[16], const void *chip, size_t length)
{
    SHA256 hash;
    uint8_t out[16];
    hash.resetHMAC(master, 16);
    hash.update(receiverDomain, sizeof(receiverDomain) - 1);
    hash.update(chip, length);
    hash.finalizeHMAC(master, 16, out, sizeof(out));
    if (!out[12] && !out[13]) out[12] = 1;
    return getReceiver(out);
}

uint32_t MurmurSession::peer() const
{
    return getReceiver(pending_ + 16);
}

uint32_t MurmurSession::sender(const uint8_t reply[MessageSize])
{
    return getReceiver(reply + 18);
}

bool MurmurSession::keyless(const uint8_t reply[MessageSize])
{
    return reply[29] & 1;
}

bool MurmurSession::alone(const uint8_t reply[MessageSize])
{
    return !(reply[29] & 3);
}

bool MurmurSession::fresh(uint8_t out[16])
{
    if (!random_ || !random_(randomContext_, out) || zero(out, 16) ||
        (haveNonce_ && equal(out, lastNonce_, 16))) {
        clean(out, 16);
        return false;
    }
    memcpy(lastNonce_, out, 16);
    haveNonce_ = true;
    return true;
}

void MurmurSession::message(Type type, const uint8_t transcript[32], uint8_t out[MessageSize]) const
{
    out[0] = version;
    out[1] = type;
    memcpy(out + 2, transcript, 32);
    if (type == Confirm || type == Grant) memcpy(out + 50, grant_, GrantSize);
    else memset(out + 50, 0, GrantSize);
    tag(master_, out, out + 34);
}

void MurmurSession::getUplink(uint8_t key[16]) const
{
    memcpy(key, uplink_, 16);
}

// Bytes that only the two ends of this exchange can make
void MurmurSession::derive(const char *domain, size_t length, uint8_t key[16]) const
{
    uint8_t out[32];
    murmur_hkdf_sha256_32(pending_, 32, master_, 16, reinterpret_cast<const uint8_t *>(domain), length, out);
    memcpy(key, out, 16);
    clean(out);
}

uint8_t MurmurSession::start(uint8_t out[MessageSize], uint16_t to)
{
    if (!isTx_) return Ignored;
    uint8_t nonce[16];
    if (!fresh(nonce)) return EntropyFailed;
    memcpy(pending_, nonce, 16);
    memset(pending_ + 16, 0, 16);
    putReceiver(pending_ + 16, to);
    clean(nonce);
    phase_ = HelloSent;
    message(Hello, pending_, out);
    return Send;
}

bool MurmurSession::retry(uint8_t out[MessageSize]) const
{
    if (phase_ == HelloSent) message(Hello, pending_, out);
    else if (phase_ == ReplySent) message(Reply, pending_, out);
    else if (phase_ == ConfirmSent) message(confirm_, pending_, out);
    else return false;
    return true;
}

void MurmurSession::activate()
{
    derive(downDomain, sizeof(downDomain) - 1, downlink_);
    memcpy(completed_, pending_, 32);
    active_ = true;
    phase_ = Established;
    haveSpare_ = false;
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
    return equal(ready + 34, in + 34, 16);
}

uint32_t MurmurSession::sessionTag() const
{
    uint8_t ready[MessageSize];
    message(Ready, completed_, ready);
    const uint32_t id = (ready[34] | ready[35] << 8 | static_cast<uint32_t>(ready[36]) << 16) & ((1u << TagBits) - 1);
    return id ? id : 1;
}

uint8_t MurmurSession::receive(const uint8_t *in, size_t length, uint8_t out[MessageSize])
{
    if (length != MessageSize || in[0] != version) return Ignored;
    const uint8_t type = in[1];
    if (isTx_ ? (type != Reply && type != Ready) : (type != Hello && type != Confirm && type != Grant))
        return Ignored;
    uint8_t expected[16];
    tag(master_, in, expected);
    bool valid = equal(expected, in + 34, 16);
    clean(expected);
    if (!valid) return Ignored;
    const uint8_t *transcript = in + 2;
    if (zero(transcript, 16)) return Ignored;

    if (!isTx_ && type == Hello) {
        const uint32_t to = getReceiver(transcript + 16);
        if (!zero(transcript + 16, 12) || (to && to != receiver())) return Ignored;
        if (active_ && equal(transcript, completed_, 16)) return Ignored;
        called_ = to;
        if (phase_ == ReplySent && equal(transcript, pending_, 16)) {
            message(Reply, pending_, out);
            return Send;
        }
        // An older HELLO arriving between the TX's retransmissions must not cost the
        // exchange it displaces: keep that one, answer it again with the same
        // challenge when its HELLO returns, and let its CONFIRM still complete it.
        if (phase_ == ReplySent && spareFresh() && equal(transcript, spare_, 16)) {
            swap32(pending_, spare_);
            const uint32_t at = pendingAt_;
            pendingAt_ = spareAt_;
            spareAt_ = at;
            message(Reply, pending_, out);
            return Send;
        }
        uint8_t nonce[16];
        if (!fresh(nonce)) return EntropyFailed;
        if (phase_ == ReplySent) {
            memcpy(spare_, pending_, 32);
            spareAt_ = pendingAt_;
            haveSpare_ = true;
        }
        pendingAt_ = now_;
        memcpy(pending_, transcript, 16);
        memcpy(pending_ + 16, nonce, 16);
        if (receiver_) putReceiver(pending_ + 16, receiver_);
        pending_[27] = (pending_[27] & 0xFC) | !active_ | met_ << 1;
        clean(nonce);
        phase_ = ReplySent;
        message(Reply, pending_, out);
        return Send;
    }

    if (zero(transcript + 16, 16)) return Ignored;
    if (isTx_ && type == Reply) {
        if (phase_ == ConfirmSent && equal(transcript, pending_, 32)) {
            message(confirm_, pending_, out);
            return Send;
        }
        if (phase_ != HelloSent || !equal(transcript, pending_, 16)) return Ignored;
        memcpy(pending_ + 16, transcript + 16, 16);
        phase_ = ConfirmSent;
        memset(grant_, 0, sizeof(grant_));
        if (renew_) {
            // A new key starts with the count of our present slot
            derive(upDomain, sizeof(upDomain) - 1, uplink_);
            count_ &= 0xFF;
            flags_ &= ~Mute;
        } else {
            derive(maskDomain, sizeof(maskDomain) - 1, grant_);
            for (size_t i = 0; i < 16; ++i) grant_[i] ^= uplink_[i];
        }
        for (size_t i = 0; i < 4; ++i) grant_[16 + i] = count_ >> 8 * i;
        grant_[GrantSize - 1] = flags_;
        confirm_ = renew_ ? Confirm : Grant;
        message(confirm_, pending_, out);
        return Send | (renew_ ? NewUplink : 0);
    }

    if (!isTx_ && (type == Confirm || type == Grant)) {
        // An old confirmation may help a peer recover a lost READY, but MUST
        // NOT reinstall keys, reset counters, or replace a newer pending HELLO.
        if (active_ && equal(transcript, completed_, 32)) {
            message(Ready, completed_, out);
            return Send;
        }
        if (phase_ == ReplySent && spareFresh() && equal(transcript, spare_, 32)) swap32(pending_, spare_);
        if (phase_ != ReplySent || !equal(transcript, pending_, 32)) return Ignored;
        uint8_t up[16];
        if (type == Confirm) derive(upDomain, sizeof(upDomain) - 1, up);
        else {
            derive(maskDomain, sizeof(maskDomain) - 1, up);
            for (size_t i = 0; i < 16; ++i) up[i] ^= in[50 + i];
        }
        const bool same = active_ && equal(up, uplink_, 16);
        memcpy(uplink_, up, 16);
        clean(up);
        count_ = 0;
        for (size_t i = 0; i < 4; ++i) count_ |= static_cast<uint32_t>(in[66 + i]) << 8 * i;
        grant_[GrantSize - 1] = in[70];
        met_ |= says(Several);
        activate();
        message(Ready, completed_, out);
        return Send | Activated | (same ? 0 : NewUplink);
    }

    if (isTx_ && type == Ready && phase_ == ConfirmSent && equal(transcript, pending_, 32)) {
        activate();
        return Activated;
    }
    return Ignored;
}

uint8_t MurmurSession::receiveFramed(const uint8_t in[MessageSize], uint8_t out[MessageSize])
{
    // The tag still covers the whole transcript, so a filled-in challenge that
    // the sender did not use fails exactly as a wrong one on the wire would.
    uint8_t full[MessageSize];
    memcpy(full, in, MessageSize);
    uint8_t result;
    if (in[1] == Reply) {
        memcpy(full + 2, pending_, 16);
        result = receive(full, MessageSize, out);
    } else if (in[1] == Confirm || in[1] == Grant || in[1] == Ready) {
        memcpy(full + 2, pending_, 32);
        result = receive(full, MessageSize, out);
        // A repeated CONFIRM for the active session re-sends READY.
        if (result == Ignored && active_ && !equal(pending_, completed_, 32)) {
            memcpy(full + 2, completed_, 32);
            result = receive(full, MessageSize, out);
        }
        // A CONFIRM for the exchange an old HELLO displaced.
        if (result == Ignored && !isTx_ && spareFresh()) {
            memcpy(full + 2, spare_, 32);
            result = receive(full, MessageSize, out);
        }
    } else {
        result = receive(full, MessageSize, out);
        // The wire leaves out which RX a HELLO is for.
        if (result == Ignored && !isTx_ && receiver_ && in[1] == Hello) {
            putReceiver(full + 18, receiver());
            result = receive(full, MessageSize, out);
        }
    }
    clean(full);
    return result;
}

uint8_t MurmurSessionFrames::pack(const uint8_t message[MurmurSession::MessageSize], uint8_t wire[50])
{
    memset(wire, 0, 50);
    memcpy(wire, message, 2);
    switch (message[1]) {
    case 1: // HELLO: TX challenge, tag (the RX challenge is zero)
        memcpy(wire + 2, message + 2, 16);
        memcpy(wire + 18, message + 34, 16);
        return 7;
    case 2: // REPLY: RX challenge, tag (the TX knows its own challenge)
        memcpy(wire + 2, message + 18, 32);
        return 7;
    case 3: // CONFIRM: tag, count (one byte is enough for a new key; both sides know both challenges), flags
        memcpy(wire + 2, message + 34, 16);
        wire[18] = message[66];
        wire[19] = message[70];
        return 4;
    case 4: // READY: tag
        memcpy(wire + 2, message + 34, 16);
        return 4;
    case 5: // GRANT: tag, grant
        memcpy(wire + 2, message + 34, 16 + MurmurSession::GrantSize);
        return 8;
    default:
        memcpy(wire, message, 50);
        return 10;
    }
}

void MurmurSessionFrames::unpack(const uint8_t wire[50], uint8_t message[MurmurSession::MessageSize])
{
    memset(message, 0, MurmurSession::MessageSize);
    memcpy(message, wire, 2);
    switch (wire[1]) {
    case 1: memcpy(message + 2, wire + 2, 16); memcpy(message + 34, wire + 18, 16); break;
    case 2: memcpy(message + 18, wire + 2, 32); break;
    case 3: memcpy(message + 34, wire + 2, 16); message[66] = wire[18]; message[70] = wire[19]; break;
    case 4: memcpy(message + 34, wire + 2, 16); break;
    case 5: memcpy(message + 34, wire + 2, 16 + MurmurSession::GrantSize); break;
    default: memcpy(message, wire, 50); break;
    }
}

uint8_t MurmurSessionFrames::fragments(uint8_t type)
{
    return type >= 1 && type <= 2 ? 7 : type == 3 || type == 4 ? 4 : type == 5 ? 8 : 10;
}

MurmurSessionFrames::MurmurSessionFrames()
    : sendId_(0), cursor_(0), count_(10), pass_(0),
      haveOutgoing_(false), sending_(false)
{
    memset(outgoing_, 0, sizeof(outgoing_));
    clear();
}

void MurmurSessionFrames::queue(const uint8_t message[MurmurSession::MessageSize])
{
    uint8_t wire[50];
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

bool MurmurSessionFrames::receive(const uint8_t *frame, size_t length,
                                  uint8_t out[MurmurSession::MessageSize])
{
    fits_ = false;
    if (length != FrameSize) return false;
    const uint8_t id = frame[0] >> 4;
    const uint8_t index = frame[0] & 15;
    if (index >= 10) return false;
    // Frames of other messages (stale ones, or noise that passed the CRC) must not
    // wipe the one in progress. Assemble two at once, each holding up to kVotes votes.
    // A frame for a third ID takes a free slot, or takes a vote from both: the message
    // the sender is repeating keeps its slot, a stale one frees it within kVotes
    // frames. So does one that nobody has sent for more than a whole pass of another one.
    // A slot out of votes keeps its fragments until another message claims it.
    Slot *found = nullptr;
    for (Slot &s : slots_) {
        if (s.id == id && (s.votes || s.have)) found = &s;
        else if (s.age < kOld) ++s.age;
        if (s.age == kOld) s.votes = 0;
    }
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
    found->age = 0;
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
    fits_ = slot.have & (slot.have - 1);
    // Fragment 0 carries the type, which sets the fragment count.
    const uint16_t all = (1u << fragments(slot.data[1])) - 1;
    if ((slot.fresh & all) != all || (slot.have & all) != all) return false;
    unpack(slot.data, out);
    slot.fresh = 0;
    last_ = static_cast<uint8_t>(&slot - slots_);
    return true;
}

void MurmurSessionFrames::used()
{
    if (last_ < 2) slots_[last_].used = true;
}

void MurmurSessionFrames::clear()
{
    memset(slots_, 0, sizeof(slots_));
    last_ = 2;
}
#endif

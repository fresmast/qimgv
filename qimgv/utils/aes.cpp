#include "aes.h"

#include <cstring>

namespace {

quint8 gmul(quint8 a, quint8 b) {
    quint8 product = 0;
    for(int i = 0; i < 8; ++i) {
        if(b & 1)
            product ^= a;
        const bool high = (a & 0x80) != 0;
        a = quint8(a << 1);
        if(high)
            a ^= 0x1b;
        b = quint8(b >> 1);
    }
    return product;
}

struct Tables {
    quint8 sbox[256];
    quint8 invSbox[256];
    Tables() {
        for(int i = 0; i < 256; ++i) {
            quint8 inverse = 0;
            if(i != 0) {
                quint8 result = 1;
                quint8 base = quint8(i);
                int exponent = 254;
                while(exponent > 0) {
                    if(exponent & 1)
                        result = gmul(result, base);
                    base = gmul(base, base);
                    exponent >>= 1;
                }
                inverse = result;
            }
            const quint8 x = inverse;
            const quint8 rotated = quint8(quint8(x << 1) | quint8(x >> 7));
            const quint8 rotated2 = quint8(quint8(x << 2) | quint8(x >> 6));
            const quint8 rotated3 = quint8(quint8(x << 3) | quint8(x >> 5));
            const quint8 rotated4 = quint8(quint8(x << 4) | quint8(x >> 4));
            sbox[i] = quint8(x ^ rotated ^ rotated2 ^ rotated3 ^ rotated4 ^ 0x63);
        }
        for(int i = 0; i < 256; ++i)
            invSbox[sbox[i]] = quint8(i);
    }
};

const Tables &tables() {
    static const Tables instance;
    return instance;
}

const quint8 kRcon[11] = {0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};

void xorBlock(quint8 *dst, const quint8 *src, int length) {
    for(int i = 0; i < length; ++i)
        dst[i] ^= src[i];
}

} // namespace

bool Aes::setKey(const QByteArray &key) {
    const int length = key.size();
    if(length != 16 && length != 24 && length != 32)
        return false;
    const int nk = length / 4;
    mRounds = nk + 6;
    const quint8 *raw = reinterpret_cast<const quint8 *>(key.constData());
    std::memcpy(mRoundKeys, raw, size_t(length));

    const Tables &t = tables();
    const int totalWords = 4 * (mRounds + 1);
    for(int i = nk; i < totalWords; ++i) {
        quint8 temp[4] = {mRoundKeys[4 * (i - 1)], mRoundKeys[4 * (i - 1) + 1],
                          mRoundKeys[4 * (i - 1) + 2], mRoundKeys[4 * (i - 1) + 3]};
        if(i % nk == 0) {
            const quint8 first = temp[0];
            temp[0] = quint8(t.sbox[temp[1]] ^ kRcon[i / nk]);
            temp[1] = t.sbox[temp[2]];
            temp[2] = t.sbox[temp[3]];
            temp[3] = t.sbox[first];
        } else if(nk > 6 && i % nk == 4) {
            for(int j = 0; j < 4; ++j)
                temp[j] = t.sbox[temp[j]];
        }
        for(int j = 0; j < 4; ++j)
            mRoundKeys[4 * i + j] = quint8(mRoundKeys[4 * (i - nk) + j] ^ temp[j]);
    }
    return true;
}

void Aes::addRoundKey(quint8 state[16], int round) const {
    xorBlock(state, mRoundKeys + 16 * round, 16);
}

void Aes::encryptBlock(const quint8 in[16], quint8 out[16]) const {
    if(!isValid()) {
        std::memset(out, 0, 16);
        return;
    }
    const Tables &t = tables();
    quint8 state[16];
    std::memcpy(state, in, 16);
    addRoundKey(state, 0);

    for(int round = 1; round <= mRounds; ++round) {
        for(int i = 0; i < 16; ++i)
            state[i] = t.sbox[state[i]];
        // ShiftRows: row r is rotated left by r bytes, column major state.
        quint8 shifted[16];
        for(int column = 0; column < 4; ++column) {
            for(int row = 0; row < 4; ++row)
                shifted[column * 4 + row] = state[((column + row) % 4) * 4 + row];
        }
        std::memcpy(state, shifted, 16);
        if(round != mRounds) {
            for(int column = 0; column < 4; ++column) {
                quint8 *c = state + column * 4;
                const quint8 a0 = c[0], a1 = c[1], a2 = c[2], a3 = c[3];
                c[0] = quint8(gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3);
                c[1] = quint8(a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3);
                c[2] = quint8(a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3));
                c[3] = quint8(gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2));
            }
        }
        addRoundKey(state, round);
    }
    std::memcpy(out, state, 16);
}

void Aes::decryptBlock(const quint8 in[16], quint8 out[16]) const {
    if(!isValid()) {
        std::memset(out, 0, 16);
        return;
    }
    const Tables &t = tables();
    quint8 state[16];
    std::memcpy(state, in, 16);
    addRoundKey(state, mRounds);

    for(int round = mRounds - 1; round >= 0; --round) {
        // InvShiftRows: row r is rotated right by r bytes.
        quint8 shifted[16];
        for(int column = 0; column < 4; ++column) {
            for(int row = 0; row < 4; ++row)
                shifted[column * 4 + row] = state[((column - row + 4) % 4) * 4 + row];
        }
        std::memcpy(state, shifted, 16);
        for(int i = 0; i < 16; ++i)
            state[i] = t.invSbox[state[i]];
        addRoundKey(state, round);
        if(round != 0) {
            for(int column = 0; column < 4; ++column) {
                quint8 *c = state + column * 4;
                const quint8 a0 = c[0], a1 = c[1], a2 = c[2], a3 = c[3];
                c[0] = quint8(gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9));
                c[1] = quint8(gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13));
                c[2] = quint8(gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11));
                c[3] = quint8(gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14));
            }
        }
    }
    std::memcpy(out, state, 16);
}

QByteArray Aes::cbcDecrypt(const QByteArray &key, const QByteArray &iv, const QByteArray &data) {
    Aes aes(key);
    if(!aes.isValid() || data.size() % 16 != 0)
        return QByteArray();
    QByteArray plain;
    plain.resize(data.size());
    quint8 previous[16] = {0};
    std::memcpy(previous, iv.left(16).constData(), size_t(qMin(16, iv.size())));
    const quint8 *source = reinterpret_cast<const quint8 *>(data.constData());
    quint8 *target = reinterpret_cast<quint8 *>(plain.data());
    for(int offset = 0; offset < data.size(); offset += 16) {
        quint8 block[16];
        aes.decryptBlock(source + offset, block);
        for(int i = 0; i < 16; ++i)
            target[offset + i] = quint8(block[i] ^ previous[i]);
        std::memcpy(previous, source + offset, 16);
    }
    return plain;
}

QByteArray Aes::cbcEncrypt(const QByteArray &key, const QByteArray &iv, const QByteArray &data) {
    Aes aes(key);
    if(!aes.isValid() || data.size() % 16 != 0)
        return QByteArray();
    QByteArray cipher;
    cipher.resize(data.size());
    quint8 previous[16] = {0};
    std::memcpy(previous, iv.left(16).constData(), size_t(qMin(16, iv.size())));
    const quint8 *source = reinterpret_cast<const quint8 *>(data.constData());
    quint8 *target = reinterpret_cast<quint8 *>(cipher.data());
    for(int offset = 0; offset < data.size(); offset += 16) {
        quint8 block[16];
        for(int i = 0; i < 16; ++i)
            block[i] = quint8(source[offset + i] ^ previous[i]);
        aes.encryptBlock(block, target + offset);
        std::memcpy(previous, target + offset, 16);
    }
    return cipher;
}

QByteArray Aes::ctrCrypt(const QByteArray &key, const QByteArray &iv, const QByteArray &data,
                         quint64 startBlock) {
    Aes aes(key);
    if(!aes.isValid())
        return QByteArray();
    QByteArray result;
    result.resize(data.size());
    quint8 counter[16] = {0};
    std::memcpy(counter, iv.left(16).constData(), size_t(qMin(16, iv.size())));
    const quint8 *source = reinterpret_cast<const quint8 *>(data.constData());
    quint8 *target = reinterpret_cast<quint8 *>(result.data());
    quint64 block = startBlock;
    int offset = 0;
    while(offset < data.size()) {
        for(int i = 7; i >= 0; --i)
            counter[8 + i] = quint8(block >> (8 * i));
        quint8 stream[16];
        aes.encryptBlock(counter, stream);
        const int count = qMin(16, data.size() - offset);
        for(int i = 0; i < count; ++i)
            target[offset + i] = quint8(source[offset + i] ^ stream[i]);
        offset += count;
        ++block;
    }
    return result;
}

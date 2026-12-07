// Read-only backend for WOLF RPG Editor / DX Library "DXArchive" containers.
//
// The implementation follows DX Library's DXArchive.cpp (the version 8 writer
// and reader), DXArchiveVer5.cpp and DXArchiveVer6.cpp.
//
// Supported:
//   * DARC_HEAD version 8 (the format written by DXArchive::EncodeArchive and
//     by WOLF RPG Editor 2.225+): plain and LZ/Huffman compressed index packs,
//     DXA_FLAG_NO_KEY, DXA_FLAG_NO_HEAD_PRESS, the classic 7 byte CRC32 based
//     keys (default key string "DXLIBARC", the WOLF 2.225 key, the binary
//     key strings of WOLF 3.00 / 3.14 and a password typed by the user) and
//     the HuffmanEncodeKB front/back split.
//   * Legacy DARC_HEAD version 5 and 6 (WOLF RPG Editor 2.01 - 2.20). Their
//     headers are XOR encrypted, so the keys known to WolfDec
//     (DEFAULT_CRYPT_MODES) are tried in turn.
//
//   * wolf-crypt archives (WOLF RPG Editor 3.31 - 3.34, crypt version 331 -
//     349): the 15 byte password stored in DARC_HEAD::Reserve drives a modified
//     AES-128 CTR stream (WolfAes.hpp) and a 768 byte XOR table (WolfCrypt.hpp).
//
// Rejected with an error message instead of garbage:
//   * WOLF 3.50+ (crypt version >= 350 needs the V35 variants), ChaCha20
//     archives (crypt version 0x64 / 0xC8) and WOLF Pro archives (>= 1010).
//   * UTF-16 file name tables (CharCodeFormat 1200/1201); WOLF writes
//     Shift-JIS names.
//
// TODO: ChaCha20 / V35 and UTF-16 name tables, plus a lookup table for the
// Huffman decoder if decoding ever shows up in profiles.

#include "archive.h"

#include <QDebug>

#include <QDateTime>
#include <QHash>
#include <QSet>
#include <QString>
#include <QVector>
#include <QtGlobal>

#if QT_VERSION < QT_VERSION_CHECK(6, 0, 0)
#include <QTextCodec>
#endif

#include <zlib.h>

#include <cstring>
#include <memory>

namespace {

// ---------------------------------------------------------------------------
// Limits. Every size and count that comes from the archive is checked against
// one of these before anything is allocated or read.
// ---------------------------------------------------------------------------
const qint64 kHeadBytes = 64;         // sizeof(DARC_HEAD)
const qint64 kHeadBytesVer5 = 28;     // sizeof(DARC_HEAD_VER5)
const qint64 kFileHeadBytes = 72;     // sizeof(DARC_FILEHEAD)
const qint64 kFileHeadBytesVer6 = 64;
const qint64 kFileHeadBytesVer5 = 44; // version >= 2
const qint64 kDirBytes = 32;          // sizeof(DARC_DIRECTORY)
const qint64 kDirBytesVer5 = 16;

const qint64 kMaxIndexBytes = 256LL * 1024 * 1024;   // decoded index pack
const qint64 kMaxCompressedIndex = 64LL * 1024 * 1024;
const qint64 kMaxEntryBytes = 1LL * 1024 * 1024 * 1024;
const int kMaxEntries = 200000;
const int kMaxDirectories = 50000;
const int kMaxNameBytes = 4096;
const int kMaxPackNum = 4096;
const int kHuffmanNodes = 511;

const quint32 kFlagNoKey = 0x00000001;      // DXA_FLAG_NO_KEY
const quint32 kFlagNoHeadPress = 0x00000002; // DXA_FLAG_NO_HEAD_PRESS
const quint64 kAttrDirectory = 0x10;         // FILE_ATTRIBUTE_DIRECTORY
const quint64 kAllOnes = ~quint64(0);

const char kDefaultKeyString[] = "DXLIBARC"; // DXArchive.cpp DefaultKeyString
const char kWolfDefaultKey[] = "WLFRPrO!p(;s5((8P@((UFWlu$#5(=";

inline bool isAllOnes(quint64 value) { return value == kAllOnes; }

void setError(QString *error, const QString &message)
{
    if(error)
        *error = message;
}

// ---------------------------------------------------------------------------
// Bounds checked little endian reader over a decoded index pack.
// ---------------------------------------------------------------------------
class Reader
{
public:
    explicit Reader(const QByteArray &data, qint64 pos = 0) : mData(data), mPos(pos) {}

    bool ok() const { return mOk; }
    qint64 remaining() const { return qint64(mData.size()) - mPos; }

    quint8 u8()
    {
        if(!mOk || remaining() < 1)
        {
            mOk = false;
            return 0;
        }
        return quint8(reinterpret_cast<const uchar *>(mData.constData())[mPos++]);
    }

    quint16 u16()
    {
        if(!mOk || remaining() < 2)
        {
            mOk = false;
            return 0;
        }
        const uchar *p = reinterpret_cast<const uchar *>(mData.constData()) + mPos;
        mPos += 2;
        return quint16(quint16(p[0]) | (quint16(p[1]) << 8));
    }

    quint32 u32()
    {
        if(!mOk || remaining() < 4)
        {
            mOk = false;
            return 0;
        }
        const uchar *p = reinterpret_cast<const uchar *>(mData.constData()) + mPos;
        mPos += 4;
        return quint32(p[0]) | (quint32(p[1]) << 8) | (quint32(p[2]) << 16)
                | (quint32(p[3]) << 24);
    }

    quint64 u64()
    {
        if(!mOk || remaining() < 8)
        {
            mOk = false;
            return 0;
        }
        const uchar *p = reinterpret_cast<const uchar *>(mData.constData()) + mPos;
        mPos += 8;
        return quint64(p[0]) | (quint64(p[1]) << 8) | (quint64(p[2]) << 16)
                | (quint64(p[3]) << 24) | (quint64(p[4]) << 32) | (quint64(p[5]) << 40)
                | (quint64(p[6]) << 48) | (quint64(p[7]) << 56);
    }

private:
    const QByteArray &mData;
    qint64 mPos = 0;
    bool mOk = true;
};

inline quint16 readU16(const QByteArray &data, qint64 pos)
{
    Reader reader(data, pos);
    return reader.u16();
}

inline quint32 readU32(const QByteArray &data, qint64 pos)
{
    Reader reader(data, pos);
    return reader.u32();
}

// ---------------------------------------------------------------------------
// DX Library key handling.
// ---------------------------------------------------------------------------

// DXArchive::KeyConv: XOR with a key that is 7 bytes (version 8) or 12 bytes
// (legacy) long, starting at \a position inside the key.
void keyConv(QByteArray &data, qint64 position, const QByteArray &key)
{
    const int keyBytes = key.size();
    if(keyBytes <= 0 || data.isEmpty())
        return;
    qint64 index = position % keyBytes;
    if(index < 0)
        index += keyBytes;
    uchar *p = reinterpret_cast<uchar *>(data.data());
    for(int i = 0; i < data.size(); ++i)
    {
        p[i] ^= uchar(key.at(int(index)));
        if(++index == keyBytes)
            index = 0;
    }
}


// ---------------------------------------------------------------------------
// wolf-crypt (WOLF RPG Editor 3.31 and newer, crypt version 331 - 349).
//
// This is not standard AES: WOLF changed the key schedule (WolfAes.hpp: the
// second byte is shifted down, the third inverted, the fourth rotated), derives
// the AES key and IV from the 15 byte password kept in DARC_HEAD::Reserve, and
// XORs the payload with a 768 byte table expanded from the same password
// (WolfCrypt.hpp). Everything below mirrors UberWolf so the streams line up.
// ---------------------------------------------------------------------------
inline quint8 rotl8(quint8 value, int count)
{
    count &= 7;
    return quint8((value << count) | (value >> ((8 - count) & 7)));
}

inline quint8 rotr8(quint8 value, int count)
{
    count &= 7;
    return quint8((value >> count) | (value << ((8 - count) & 7)));
}

inline quint8 xtime(quint8 value)
{
    return quint8((value << 1) ^ ((value >> 7) * 0x1B));
}

quint8 gfMul(quint8 a, quint8 b)
{
    quint8 product = 0;
    for(int i = 0; i < 8; ++i)
    {
        if(b & 1)
            product ^= a;
        const bool high = (a & 0x80) != 0;
        a = quint8(a << 1);
        if(high)
            a ^= 0x1B;
        b = quint8(b >> 1);
    }
    return product;
}

const quint8 *wolfSbox()
{
    static quint8 sbox[256];
    static bool ready = false;
    if(!ready)
    {
        quint8 inverse[256] = { 0 };
        for(int i = 1; i < 256; ++i)
        {
            for(int j = 1; j < 256; ++j)
            {
                if(gfMul(quint8(i), quint8(j)) == 1)
                {
                    inverse[i] = quint8(j);
                    break;
                }
            }
        }
        for(int i = 0; i < 256; ++i)
        {
            const quint8 x = inverse[i];
            sbox[i] = quint8(x ^ rotl8(x, 1) ^ rotl8(x, 2) ^ rotl8(x, 3)
                             ^ rotl8(x, 4) ^ 0x63);
        }
        ready = true;
    }
    return sbox;
}

void wolfCipherBlock(quint8 state[16], const quint8 *roundKey)
{
    const quint8 *sbox = wolfSbox();
    for(int i = 0; i < 16; ++i)
        state[i] ^= roundKey[i];

    for(int round = 1; round <= 10; ++round)
    {
        for(int i = 0; i < 16; ++i)
            state[i] = sbox[state[i]];

        quint8 temp = state[1];
        state[1] = state[5];
        state[5] = state[9];
        state[9] = state[13];
        state[13] = temp;

        temp = state[2];
        state[2] = state[10];
        state[10] = temp;

        temp = state[6];
        state[6] = state[14];
        state[14] = temp;

        temp = state[3];
        state[3] = state[15];
        state[15] = state[11];
        state[11] = state[7];
        state[7] = temp;

        if(round != 10)
        {
            for(int column = 0; column < 4; ++column)
            {
                quint8 *s = state + column * 4;
                const quint8 first = s[0];
                const quint8 mixed = quint8(s[1] ^ s[0] ^ s[2] ^ s[3]);
                s[0] ^= quint8(mixed ^ xtime(quint8(s[1] ^ s[0])));
                s[1] ^= quint8(mixed ^ xtime(quint8(s[2] ^ s[1])));
                s[2] ^= quint8(mixed ^ xtime(quint8(s[2] ^ s[3])));
                s[3] ^= quint8(mixed ^ xtime(quint8(s[3] ^ first)));
            }
        }

        for(int i = 0; i < 16; ++i)
            state[i] ^= roundKey[round * 16 + i];
    }
}

// WolfAes.hpp::keyExpansion. Only the round constant step differs from AES.
void wolfKeyExpansion(const quint8 key[16], quint8 *roundKey)
{
    static const quint8 rcon[11] = { 0x8D, 0x01, 0x02, 0x04, 0x08, 0x10,
                                     0x20, 0x40, 0x80, 0x1B, 0x36 };
    const quint8 *sbox = wolfSbox();
    std::memcpy(roundKey, key, 16);
    for(int i = 4; i < 44; ++i)
    {
        quint8 temp[4];
        std::memcpy(temp, roundKey + (i - 1) * 4, 4);
        if(i % 4 == 0)
        {
            const quint8 first = temp[0];
            temp[0] = temp[1];
            temp[1] = temp[2];
            temp[2] = temp[3];
            temp[3] = first;

            temp[0] = quint8(sbox[temp[0]] ^ rcon[i / 4]);
            temp[1] = quint8(sbox[temp[1]] >> 4);
            temp[2] = quint8(~sbox[temp[2]]);
            temp[3] = rotr8(sbox[temp[3]], 7);
        }
        for(int j = 0; j < 4; ++j)
            roundKey[i * 4 + j] = quint8(roundKey[(i - 4) * 4 + j] ^ temp[j]);
    }
}

// WolfAes.hpp::initAES128 for crypt versions below 0x15E. The archive stores
// the four "ProKey" bytes as zero, so the pro key mix is a no-op.
void wolfInitAes128(quint8 *roundKey, const quint8 pwd[15])
{
    quint8 key[16] = { 0 };
    quint8 iv[16] = { 0 };
    for(int i = 0; i < 15; ++i)
    {
        key[i] ^= quint8(pwd[(i * 7) % 15] + i * i);
        iv[i] ^= quint8(pwd[(i * 11) % 15] - i * i);
        key[15] ^= quint8(pwd[i] + i * 3);
        iv[15] ^= quint8(pwd[i] + i * 5);
    }
    wolfKeyExpansion(key, roundKey);
    std::memcpy(roundKey + 176, iv, 16);
}

// WolfAes.hpp::aesCtrXCrypt. The IV lives in roundKey[176..191] and is a big
// endian counter; \a byteOffset lets callers continue a stream.
void wolfAesCtrX(quint8 *data, qint64 length, const quint8 *roundKey, quint64 byteOffset)
{
    quint8 iv[16];
    std::memcpy(iv, roundKey + 176, 16);

    const quint64 blocks = byteOffset / 16;
    int skip = int(byteOffset % 16);
    for(quint64 i = 0; i < blocks; ++i)
    {
        for(int b = 15; b >= 0; --b)
        {
            if(iv[b] == 0xFF)
            {
                iv[b] = 0;
                continue;
            }
            ++iv[b];
            break;
        }
    }

    qint64 done = 0;
    while(done < length)
    {
        quint8 stream[16];
        std::memcpy(stream, iv, 16);
        wolfCipherBlock(stream, roundKey);

        for(int b = 15; b >= 0; --b)
        {
            if(iv[b] == 0xFF)
            {
                iv[b] = 0;
                continue;
            }
            ++iv[b];
            break;
        }

        for(int b = skip; b < 16 && done < length; ++b, ++done)
            data[done] ^= stream[b];
        skip = 0;
    }
}

// MSVC srand/rand (WolfRng.hpp uses the MSVC implementation on Windows).
struct MsvcRng
{
    quint32 state = 1;
    explicit MsvcRng(quint32 seed) : state(seed) {}
    quint32 next()
    {
        state = state * 214013u + 2531011u;
        return (state >> 16) & 0x7FFF;
    }
};

// WolfCrypt.hpp::initWolfCrypt without the "other" and Pro key variants.
QByteArray wolfSpecialKey(const QByteArray &password)
{
    if(password.size() < 15)
        return QByteArray();

    const quint8 *pwd = reinterpret_cast<const quint8 *>(password.constData());
    quint8 s3 = 0;
    const int length = pwd[11] / 3;
    for(int i = 0; i < length; ++i)
        s3 = quint8(i ^ rotr8(quint8(s3 ^ pwd[i % 15]), 3));

    quint8 fac[3] = { 0 };
    MsvcRng rng(quint32(pwd[2]) * quint32(pwd[5]) + quint32(pwd[12]) + quint32(s3));
    fac[s3 % 3] = quint8(rng.next() % 256);

    QByteArray key(768, '\0');
    quint8 *out = reinterpret_cast<quint8 *>(key.data());
    for(int i = 0; i < 256; ++i)
    {
        const quint32 rn = rng.next() & 0xFFFF;
        out[i] = quint8(fac[0] ^ (rng.next() & 0xFF));
        out[i + 256] = quint8(fac[1] ^ (rn >> 8));
        out[i + 512] = quint8(fac[2] ^ (rn & 0xFF));
    }
    return key;
}

// Key string of "Wolf RPG v3.31" (WolfDec.cpp DEFAULT_CRYPT_MODES, crypt
// version 0x14B); the trailing zero is a C terminator, not part of the string.
const quint8 kWolf331KeyBytes[] = {
    0xCA, 0x08, 0x4C, 0x5D, 0x17, 0x0D, 0xDA, 0xA1, 0xD7, 0x27, 0xC8, 0x41,
    0x54, 0x38, 0x82, 0x32, 0x54, 0xB7, 0xF9, 0x46, 0x8E, 0x13, 0x6B, 0xCA,
    0xD0, 0x5C, 0x95, 0x95, 0xE2, 0xDC, 0x03, 0x53, 0x60, 0x9B, 0x4A, 0x38,
    0x17, 0xF3, 0x69, 0x59, 0xA4, 0xC7, 0x9A, 0x43, 0x63, 0xE6, 0x54, 0xAF,
    0xDB, 0xBB, 0x43, 0x58, 0x00
};

QByteArray wolf331KeyString()
{
    return QByteArray(reinterpret_cast<const char *>(kWolf331KeyBytes),
                      int(sizeof(kWolf331KeyBytes)));
}

// WolfCrypt.hpp::initWolfCrypt with other = true: a second 768 byte table is
// derived from the same password plus the key string, and the whole archive
// body is XORed with it before the AES pass (DXArchive.cpp:2795).
QByteArray wolfOtherKey(const QByteArray &password, const QByteArray &keyString)
{
    if(password.size() < 15 || keyString.isEmpty())
        return QByteArray();

    const quint8 *pwd = reinterpret_cast<const quint8 *>(password.constData());
    quint8 s3 = 0;
    const int length = pwd[8] / 4;
    for(int i = 0; i < length; ++i)
        s3 = quint8(i ^ rotr8(quint8(s3 ^ pwd[i % 15]), 2));

    quint8 fac[3] = { 0 };
    MsvcRng rng(quint32(pwd[2]) * quint32(pwd[5]) + quint32(pwd[12]) + quint32(s3));
    fac[s3 % 3] = quint8(rng.next() % 256);

    QByteArray key(768, '\0');
    quint8 *out = reinterpret_cast<quint8 *>(key.data());
    for(int i = 0; i < 256; ++i)
    {
        const quint32 rn = rng.next() & 0xFFFF;
        out[i] = quint8(fac[0] ^ (rng.next() & 0xFF));
        out[i + 256] = quint8(fac[1] ^ (rn >> 8));
        out[i + 512] = quint8(fac[2] ^ (rn & 0xFF));
    }

    int saltLength = keyString.size();
    while(saltLength > 0 && keyString.at(saltLength - 1) == '\0')
        --saltLength;
    if(saltLength <= 0)
        return QByteArray();

    quint8 salt[128];
    for(int i = 0; i < 128; ++i)
        salt[i] = quint8(quint8(i / saltLength) + quint8(keyString.at(i % saltLength)));

    for(int i = 0; i < 3; ++i)
    {
        qint32 t = s3;
        for(int j = 0; j < 256; ++j)
        {
            bool skip = false;
            const quint8 curS = salt[j & 0x7F];
            const quint8 curS2 = salt[(j + i) % 0x80];
            const quint8 curK = out[i * 256 + j];
            const quint8 sXk = quint8(curS ^ curK);
            const quint8 round = quint8((int(curS2) | (int(curS) << 8)) % 7);
            quint8 newK = sXk;

            switch(round)
            {
            case 1:
                if((curS2 % 0xB) == 0)
                    newK = curK;
                break;
            case 2:
                if((curS % 0x1D) == 0)
                    newK = quint8(~sXk);
                break;
            case 3:
                if(((round + j) % 0x25) == 0)
                    newK = quint8(curS2 ^ sXk);
                break;
            case 4:
                if(((curS + curS2) % 97) == 0)
                    newK = quint8(curS + sXk);
                break;
            case 5:
                if(((j * round) % 0x7B) == 0)
                    newK = quint8(sXk ^ quint8(t));
                break;
            case 6:
                if(curS == 0xFF && curS2 == 0)
                {
                    newK = 0;
                    skip = true;
                }
                break;
            default:
                break;
            }

            if(((j + i) % ((curS % 5) + 1)) == 0)
                newK = quint8(newK ^ quint8(t));
            else if(skip)
                newK = quint8(~sXk);

            out[i * 256 + j] = newK;
            t += i;
        }
    }

    return key;
}

// WolfCrypt.hpp::wolfCrypt for crypt versions below 0x15E.
void wolfCryptXor(quint8 *data, qint64 length, qint64 start, const QByteArray &key)
{
    if(length <= 0 || key.size() < 768)
        return;
    const quint8 *table = reinterpret_cast<const quint8 *>(key.constData());
    quint32 v1 = quint32(start % 256);
    quint32 v2 = quint32((start / 256) % 256);
    quint32 v3 = quint32((start / 0x10000) % 256);
    for(qint64 i = 0; i < length; ++i)
    {
        data[i] ^= table[v1++] ^ table[v2 + 256] ^ table[v3 + 512];
        if(v1 == 256)
        {
            v1 = 0;
            ++v2;
            if(v2 == 256)
            {
                v2 = 0;
                v3 = (v3 + 1) % 256;
            }
        }
    }
}

// WolfCrypt.hpp::cryptAddresses. Unmasks the four 64 bit address fields of
// DARC_HEAD with a MSVC rand() stream seeded from the password.
void cryptAddresses(QByteArray &head, const QByteArray &password)
{
    if(head.size() < 40 || password.size() < 15)
        return;
    const quint8 *pwd = reinterpret_cast<const quint8 *>(password.constData());
    MsvcRng rng(quint32(pwd[0]) + quint32(pwd[7]) * quint32(pwd[12]));
    for(int i = 0; i < 4; ++i)
    {
        for(int j = 3; j >= 0; --j)
        {
            const quint32 value = rng.next() & 0xFFFF;
            const int pos = 8 + i * 8 + j * 2;
            head[pos] = char(quint8(head.at(pos)) ^ quint8(value & 0xFF));
            head[pos + 1] = char(quint8(head.at(pos + 1)) ^ quint8((value >> 8) & 0xFF));
        }
    }
}

// DXArchive::KeyCreate. Reflected CRC32 (zlib) over the even and the odd bytes
// of the key string; the first CRC yields key[0..3], the second key[4..6].
QByteArray mainKey(const QByteArray &source)
{
    QByteArray text = source;
    if(text.size() < 4)
        text.append(kDefaultKeyString, int(sizeof(kDefaultKeyString)) - 1);

    QByteArray even;
    QByteArray odd;
    even.reserve(text.size() / 2 + 1);
    odd.reserve(text.size() / 2 + 1);
    for(int i = 0; i < text.size(); ++i)
    {
        if(i & 1)
            odd.append(text.at(i));
        else
            even.append(text.at(i));
    }

    const uLong crc0 = crc32(0L, reinterpret_cast<const Bytef *>(even.constData()),
                             uInt(even.size()));
    const uLong crc1 = crc32(0L, reinterpret_cast<const Bytef *>(odd.constData()),
                             uInt(odd.size()));

    QByteArray key(7, '\0');
    key[0] = char(quint8(crc0));
    key[1] = char(quint8(crc0 >> 8));
    key[2] = char(quint8(crc0 >> 16));
    key[3] = char(quint8(crc0 >> 24));
    key[4] = char(quint8(crc1));
    key[5] = char(quint8(crc1 >> 8));
    key[6] = char(quint8(crc1 >> 16));
    return key;
}

// DXArchive_VER5::KeyCreate / DXArchive_VER6::KeyCreate. The password is
// repeated to twelve bytes and then transformed byte by byte.
QByteArray legacyKey(const QByteArray &password)
{
    uchar raw[12];
    if(password.isEmpty())
    {
        std::memset(raw, 0xaa, sizeof(raw));
    }
    else
    {
        for(int i = 0; i < 12; ++i)
            raw[i] = uchar(password.at(i % password.size()));
    }

    uchar key[12];
    key[0] = uchar(~raw[0]);
    key[1] = uchar((raw[1] >> 4) | (raw[1] << 4));
    key[2] = uchar(raw[2] ^ 0x8a);
    key[3] = uchar(~((raw[3] >> 4) | (raw[3] << 4)));
    key[4] = uchar(~raw[4]);
    key[5] = uchar(raw[5] ^ 0xac);
    key[6] = uchar(~raw[6]);
    key[7] = uchar(~((raw[7] >> 3) | (raw[7] << 5)));
    key[8] = uchar((raw[8] >> 5) | (raw[8] << 3));
    key[9] = uchar(raw[9] ^ 0x7f);
    key[10] = uchar(((raw[10] >> 4) | (raw[10] << 4)) ^ 0xd6);
    key[11] = uchar(raw[11] ^ 0xcc);
    return QByteArray(reinterpret_cast<const char *>(key), 12);
}

// ---------------------------------------------------------------------------
// Name records and timestamps.
// ---------------------------------------------------------------------------
QString decodeShiftJis(const QByteArray &raw)
{
#if QT_VERSION < QT_VERSION_CHECK(6, 0, 0)
    if(QTextCodec *codec = QTextCodec::codecForName("Shift-JIS"))
    {
        const QString text = codec->toUnicode(raw);
        if(!text.isEmpty())
            return text;
    }
#endif
    return QString::fromLocal8Bit(raw);
}

bool sanitizeName(QString &name)
{
    name.replace(QLatin1Char('\\'), QLatin1Char('/'));
    if(name.isEmpty() || name == QLatin1String(".") || name == QLatin1String(".."))
        return false;
    if(name.contains(QLatin1Char('/')))
        return false;
    for(int i = 0; i < name.size(); ++i)
    {
        const ushort code = name.at(i).unicode();
        if(code < 0x20 || code == 0x7f)
            return false;
    }
    return true;
}

QDateTime fromFileTime(quint64 fileTime)
{
    if(fileTime == 0)
        return QDateTime();
    // FILETIME counts 100ns units since 1601-01-01; 11644473600000 ms shift.
    const qint64 msecs = qint64(fileTime / 10000ULL) - 11644473600000LL;
    if(msecs < 0 || msecs > 253402300799000LL) // before 1601 or after 9999
        return QDateTime();
    return QDateTime::fromMSecsSinceEpoch(msecs, Qt::UTC);
}

struct NameRecord
{
    QString name;
    QByteArray upper; // stored ASCII upper case name, used for the file key
    bool ok = false;
};

// At NameP + address: u16 PackNum, u16 Parity, PackNum * 4 bytes of upper case
// name, then the real Shift-JIS name, NUL terminated.
NameRecord readNameRecord(const QByteArray &pack, quint64 address)
{
    NameRecord record;
    const qint64 packSize = qint64(pack.size());
    if(address > quint64(packSize))
        return record;
    const qint64 start = qint64(address);
    if(start + 4 > packSize)
        return record;

    const quint16 packNum = readU16(pack, start);
    if(packNum == 0 || packNum > kMaxPackNum)
        return record;

    const qint64 upperPos = start + 4;
    const qint64 namePos = upperPos + qint64(packNum) * 4;
    if(namePos <= upperPos || namePos >= packSize)
        return record;

    qint64 end = namePos;
    const qint64 limit = qMin<qint64>(packSize, namePos + kMaxNameBytes);
    while(end < limit && pack.at(int(end)) != '\0')
        ++end;
    if(end >= packSize || end == namePos)
        return record;

    record.upper = pack.mid(int(upperPos), int(packNum) * 4);
    while(!record.upper.isEmpty() && record.upper.at(record.upper.size() - 1) == '\0')
        record.upper.chop(1);

    record.name = decodeShiftJis(pack.mid(int(namePos), int(end - namePos)));
    if(!sanitizeName(record.name))
        return record;

    record.ok = true;
    return record;
}

// ---------------------------------------------------------------------------
// Huffman decoder (DX Library Huffman.cpp).
//
// The 256 entry weight table is written MSB first, the entropy coded payload is
// read LSB first - both bit orders are reproduced below.
// ---------------------------------------------------------------------------
class MsbBitReader
{
public:
    MsbBitReader(const uchar *data, qint64 size) : mData(data), mBits(size * 8) {}

    bool read(int count, quint64 &value)
    {
        if(count <= 0 || count > 63 || mPos + qint64(count) > mBits)
            return false;
        quint64 result = 0;
        for(int i = 0; i < count; ++i)
        {
            const int bit = (mData[mPos >> 3] >> (7 - int(mPos & 7))) & 1;
            result = (result << 1) | quint64(bit);
            ++mPos;
        }
        value = result;
        return true;
    }

    qint64 bitPos() const { return mPos; }

private:
    const uchar *mData;
    qint64 mBits;
    qint64 mPos = 0;
};

struct HuffNode
{
    quint64 weight;
    qint16 child[2];
    qint16 parent;
};

bool huffmanDecode(const QByteArray &input, qint64 maxOutput, QByteArray &output)
{
    if(input.size() < 4 || maxOutput <= 0)
        return false;

    const uchar *data = reinterpret_cast<const uchar *>(input.constData());
    const qint64 dataBits = qint64(input.size()) * 8;
    MsbBitReader bits(data, qint64(input.size()));

    quint64 value = 0;
    if(!bits.read(6, value))
        return false;
    const int originalBits = int(value) + 1;
    if(originalBits > 63)
        return false;
    quint64 originalSize = 0;
    if(!bits.read(originalBits, originalSize))
        return false;
    if(originalSize > quint64(maxOutput) || originalSize > quint64(kMaxEntryBytes))
        return false;

    if(!bits.read(6, value))
        return false;
    const int pressBits = int(value) + 1;
    if(pressBits > 63)
        return false;
    quint64 pressSize = 0;
    if(!bits.read(pressBits, pressSize) || pressSize == 0)
        return false;

    quint16 weight[256];
    for(int i = 0; i < 256; ++i)
    {
        if(!bits.read(3, value))
            return false;
        const int width = (int(value) + 1) * 2;
        quint64 minus = 0;
        if(!bits.read(1, minus))
            return false;
        quint64 delta = 0;
        if(!bits.read(width, delta))
            return false;
        const quint16 step = quint16(delta & 0xffff);
        if(i == 0)
            weight[0] = step;
        else
            weight[i] = quint16(minus ? quint16(weight[i - 1] - step)
                                      : quint16(weight[i - 1] + step));
    }

    const qint64 headerBytes = (bits.bitPos() + 7) / 8;
    if(headerBytes >= qint64(input.size()))
        return false;

    // Rebuild the very same tree the encoder produced. Ties keep the lower
    // node index because the comparisons below are strict.
    QVector<HuffNode> node(kHuffmanNodes);
    for(int i = 0; i < kHuffmanNodes; ++i)
    {
        node[i].weight = 0;
        node[i].child[0] = -1;
        node[i].child[1] = -1;
        node[i].parent = -1;
    }
    for(int i = 0; i < 256; ++i)
        node[i].weight = weight[i];

    int dataNum = 256;
    int nodeNum = 256;
    while(dataNum > 1)
    {
        int min1 = -1;
        int min2 = -1;
        int nodeIndex = 0;
        for(int i = 0; i < dataNum; ++nodeIndex)
        {
            if(nodeIndex >= kHuffmanNodes)
                return false;
            if(node[nodeIndex].parent != -1)
                continue;
            ++i;
            if(min1 < 0 || node[min1].weight > node[nodeIndex].weight)
            {
                min2 = min1;
                min1 = nodeIndex;
            }
            else if(min2 < 0 || node[min2].weight > node[nodeIndex].weight)
            {
                min2 = nodeIndex;
            }
        }
        if(min1 < 0 || min2 < 0 || nodeNum >= kHuffmanNodes)
            return false;
        node[nodeNum].weight = node[min1].weight + node[min2].weight;
        node[nodeNum].child[0] = qint16(min1);
        node[nodeNum].child[1] = qint16(min2);
        node[min1].parent = qint16(nodeNum);
        node[min2].parent = qint16(nodeNum);
        ++nodeNum;
        --dataNum;
    }

    if(originalSize == 0)
        return false;
    output.resize(int(originalSize));
    uchar *dest = reinterpret_cast<uchar *>(output.data());
    qint64 bitPos = headerBytes * 8;
    for(quint64 i = 0; i < originalSize; ++i)
    {
        int nodeIndex = kHuffmanNodes - 1; // root
        while(nodeIndex > 255)
        {
            if(bitPos >= dataBits)
                return false;
            const int bit = (data[bitPos >> 3] >> (bitPos & 7)) & 1;
            ++bitPos;
            const int child = node[nodeIndex].child[bit];
            if(child < 0)
                return false;
            nodeIndex = child;
        }
        dest[i] = uchar(nodeIndex);
    }
    return true;
}

// ---------------------------------------------------------------------------
// DX Library LZ decoder (DXArchive::Decode).
// ---------------------------------------------------------------------------
bool lzDecode(const QByteArray &input, qint64 expectedSize, QByteArray &output)
{
    if(input.size() < 9)
        return false;
    const uchar *src = reinterpret_cast<const uchar *>(input.constData());
    const quint32 destSize = quint32(src[0]) | (quint32(src[1]) << 8) | (quint32(src[2]) << 16)
            | (quint32(src[3]) << 24);
    const quint32 storedSize = quint32(src[4]) | (quint32(src[5]) << 8)
            | (quint32(src[6]) << 16) | (quint32(src[7]) << 24);
    if(storedSize < 9 || qint64(storedSize) > qint64(input.size()))
        return false;
    if(expectedSize >= 0 && qint64(destSize) != expectedSize)
        return false;
    if(qint64(destSize) > kMaxEntryBytes)
        return false;

    output.resize(int(destSize));
    uchar *dest = reinterpret_cast<uchar *>(output.data());

    qint64 srcSize = qint64(storedSize) - 9;
    const uchar *sp = src + 9;
    const quint32 keyCode = src[8];
    qint64 produced = 0;
    quint32 index = 0;

    while(srcSize > 0)
    {
        if(*sp != keyCode)
        {
            if(produced >= qint64(destSize))
                return false;
            dest[produced++] = *sp++;
            --srcSize;
            continue;
        }
        if(srcSize < 2)
            return false;
        if(sp[1] == keyCode)
        {
            if(produced >= qint64(destSize))
                return false;
            dest[produced++] = uchar(keyCode);
            sp += 2;
            srcSize -= 2;
            continue;
        }

        quint32 code = sp[1];
        if(code > keyCode)
            --code;
        sp += 2;
        srcSize -= 2;

        quint32 length = code >> 3;
        if(code & 0x4)
        {
            if(srcSize < 1)
                return false;
            length |= quint32(*sp) << 5;
            ++sp;
            --srcSize;
        }
        length += 4; // MIN_COMPRESS (DXArchive.cpp:24)

        switch(code & 0x3)
        {
        case 0:
            if(srcSize < 1)
                return false;
            index = *sp;
            ++sp;
            --srcSize;
            break;
        case 1:
            if(srcSize < 2)
                return false;
            index = quint32(sp[0]) | (quint32(sp[1]) << 8);
            sp += 2;
            srcSize -= 2;
            break;
        case 2:
            if(srcSize < 3)
                return false;
            index = quint32(sp[0]) | (quint32(sp[1]) << 8) | (quint32(sp[2]) << 16);
            sp += 3;
            srcSize -= 3;
            break;
        default:
            break; // reuse the previous distance
        }
        ++index;

        if(index == 0 || qint64(index) > produced)
            return false;
        if(qint64(length) > qint64(destSize) - produced)
            return false;

        if(qint64(index) < qint64(length))
        {
            quint32 amount = index;
            while(length > amount)
            {
                std::memcpy(dest + produced, dest + produced - amount, amount);
                produced += amount;
                length -= amount;
                amount += amount;
            }
            if(length != 0)
            {
                std::memcpy(dest + produced, dest + produced - amount, length);
                produced += length;
            }
        }
        else
        {
            std::memcpy(dest + produced, dest + produced - index, length);
            produced += length;
        }
    }

    return produced == qint64(destSize);
}

// ---------------------------------------------------------------------------
// Archive layout as read from DARC_HEAD / DARC_HEAD_VER5 / DARC_HEAD_VER6.
// ---------------------------------------------------------------------------
struct Geometry
{
    int version = 8;
    quint32 cryptVersion = 0;   // Flags high 16 bits, selects the encryption scheme
    qint64 archiveSize = 0;
    qint64 headSize = 0;        // decoded index pack size
    qint64 dataStart = 0;
    qint64 nameTable = 0;
    qint64 fileTableOffset = 0; // relative to the index pack
    qint64 dirTableOffset = 0;  // relative to the index pack
    qint64 fileHeadBytes = kFileHeadBytes;
    qint64 dirBytes = kDirBytes;
    bool noKey = false;
    bool noHeadPress = false;
    quint8 huffmanKb = 0xff;
    QByteArray key;             // header (and legacy data) key
};

struct FileLoc
{
    qint64 offset = 0;     // absolute offset of the stored data
    qint64 storedSize = 0; // bytes on disk
    qint64 size = 0;       // decoded size
    qint64 pressSize = -1; // LZ size, -1 when not LZ compressed
    qint64 huffSize = -1;  // Huffman size, -1 when not Huffman compressed
    QByteArray key;        // per file key, empty when no key is used
};

// ---------------------------------------------------------------------------
// Index walk. Returns false for every inconsistency so that a wrong key is
// rejected instead of producing garbage entries.
// ---------------------------------------------------------------------------
struct PendingDir
{
    qint64 offset = 0; // inside the directory table
    QString path;
    QVector<QByteArray> ancestors; // upper case names, nearest directory first
};

bool buildIndex(const QByteArray &pack, const Geometry &geo, bool perFileKeys,
                const QByteArray &password, QVector<Archive::Entry> &entries,
                QHash<QString, FileLoc> &files)
{
    const qint64 packSize = qint64(pack.size());
    if(packSize < geo.dirBytes || packSize < 16)
        return false;
    if(geo.fileTableOffset < 0 || geo.fileTableOffset > packSize)
        return false;
    if(geo.dirTableOffset < geo.fileTableOffset || geo.dirTableOffset > packSize)
        return false;
    if(geo.fileHeadBytes < 40 || geo.fileHeadBytes > kFileHeadBytes)
        return false;

    QVector<PendingDir> queue;
    QSet<qint64> visited;
    queue.append(PendingDir());

    while(!queue.isEmpty())
    {
        if(entries.size() > kMaxEntries || visited.size() > kMaxDirectories)
            return false;
        const PendingDir dir = queue.takeFirst();
        if(visited.contains(dir.offset))
            continue;
        visited.insert(dir.offset);

        const qint64 dirPos = geo.dirTableOffset + dir.offset;
        if(dirPos < geo.dirTableOffset || dirPos + geo.dirBytes > packSize)
            return false;

        Reader record(pack, dirPos);
        quint64 headCount = 0;
        quint64 headAddress = 0;
        if(geo.dirBytes == kDirBytesVer5)
        {
            // DARC_DIRECTORY_VER5: four 32 bit fields.
            record.u32(); // DirectoryAddress: own file head, unused here
            record.u32(); // ParentDirectoryAddress
            headCount = record.u32();
            headAddress = record.u32();
        }
        else
        {
            record.u64(); // DirectoryAddress: own file head, unused here
            record.u64(); // ParentDirectoryAddress
            headCount = record.u64();
            headAddress = record.u64();
        }
        if(!record.ok())
            return false;

        if(headCount > quint64(kMaxEntries))
            return false;
        const qint64 headsPos = geo.fileTableOffset + qint64(headAddress);
        if(headsPos < geo.fileTableOffset || headsPos > packSize)
            return false;
        if(qint64(headCount) * geo.fileHeadBytes > packSize - headsPos)
            return false;

        for(quint64 i = 0; i < headCount; ++i)
        {
            Reader head(pack, headsPos + qint64(i) * geo.fileHeadBytes);
            quint64 nameAddress = 0;
            quint64 attributes = 0;
            quint64 writeTime = 0;
            quint64 dataAddress = 0;
            quint64 dataSize = 0;
            quint64 pressSize = kAllOnes;
            quint64 huffSize = kAllOnes;
            if(geo.fileHeadBytes == kFileHeadBytesVer5)
            {
                // DARC_FILEHEAD_VER5: 32 bit name, attributes and addresses,
                // FILETIME timestamps, 32 bit sizes (44 bytes in total).
                nameAddress = head.u32();
                attributes = head.u32();
                head.u64(); // creation time
                head.u64(); // access time
                writeTime = head.u64();
                dataAddress = head.u32();
                dataSize = head.u32();
                const quint32 press = head.u32();
                pressSize = press == 0xffffffffu ? kAllOnes : quint64(press);
            }
            else
            {
                // DARC_FILEHEAD version 6 (64 bytes) and 8 (72 bytes).
                nameAddress = head.u64();
                attributes = head.u64();
                head.u64(); // creation time
                head.u64(); // access time
                writeTime = head.u64();
                dataAddress = head.u64();
                dataSize = head.u64();
                pressSize = head.u64();
                if(geo.fileHeadBytes >= kFileHeadBytes)
                    huffSize = head.u64();
            }
            if(!head.ok())
                return false;

            const NameRecord name = readNameRecord(pack, nameAddress);
            if(!name.ok)
                return false;

            QString fullPath = dir.path;
            if(!fullPath.isEmpty())
                fullPath += QLatin1Char('/');
            fullPath += name.name;

            if((attributes & kAttrDirectory) != 0)
            {
                const qint64 childPos = geo.dirTableOffset + qint64(dataAddress);
                if(dataAddress > quint64(packSize) || childPos < geo.dirTableOffset
                   || childPos + geo.dirBytes > packSize)
                    return false;

                PendingDir child;
                child.offset = qint64(dataAddress);
                child.path = fullPath;
                child.ancestors.reserve(dir.ancestors.size() + 1);
                child.ancestors.append(name.upper);
                for(const QByteArray &ancestor : dir.ancestors)
                    child.ancestors.append(ancestor);
                queue.append(child);

                Archive::Entry entry;
                entry.name = fullPath;
                entry.isDir = true;
                entry.mtime = fromFileTime(writeTime);
                entries.append(entry);
                continue;
            }

            if(dataSize > quint64(kMaxEntryBytes))
                return false;

            qint64 storedSize = qint64(dataSize);
            if(!isAllOnes(huffSize))
            {
                if(huffSize > quint64(kMaxEntryBytes))
                    return false;
                if(!isAllOnes(pressSize) && (pressSize == 0 || pressSize > quint64(kMaxEntryBytes)))
                    return false;
                // Without LZ the Huffman block covers the raw file data, so the
                // split threshold below is DataSize as well (DXArchive.cpp:2502).
                const qint64 contentSize = isAllOnes(pressSize) ? qint64(dataSize)
                                                               : qint64(pressSize);
                storedSize = qint64(huffSize);
                const qint64 kb = geo.huffmanKb == 0xff ? 0 : qint64(geo.huffmanKb) * 1024;
                if(kb > 0 && contentSize > 2 * kb)
                    storedSize += contentSize - 2 * kb;
            }
            else if(!isAllOnes(pressSize))
            {
                if(pressSize == 0 || pressSize > quint64(kMaxEntryBytes))
                    return false;
                storedSize = qint64(pressSize);
            }

            const qint64 offset = geo.dataStart + qint64(dataAddress);
            if(dataAddress > quint64(geo.archiveSize) || offset < geo.dataStart
               || offset > geo.archiveSize)
                return false;
            if(storedSize < 0 || storedSize > geo.archiveSize - offset)
                return false;

            Archive::Entry entry;
            entry.name = fullPath;
            entry.size = qint64(dataSize);
            entry.compressedSize = storedSize;
            entry.dataOffset = offset;
            entry.mtime = fromFileTime(writeTime);

            FileLoc location;
            location.offset = offset;
            location.storedSize = storedSize;
            location.size = qint64(dataSize);
            location.pressSize = isAllOnes(pressSize) ? -1 : qint64(pressSize);
            location.huffSize = isAllOnes(huffSize) ? -1 : qint64(huffSize);
            if(!geo.noKey)
            {
                if(perFileKeys)
                {
                    // DXArchive::CreateKeyFileString: password, upper case file
                    // name, then the upper case names of the containing
                    // directory and its ancestors, root directory excluded.
                    QByteArray keyString = password;
                    keyString.append(name.upper);
                    for(const QByteArray &ancestor : dir.ancestors)
                        keyString.append(ancestor);
                    location.key = mainKey(keyString);
                }
                else
                {
                    location.key = geo.key;
                }
            }

            if(files.contains(fullPath))
                continue;
            entries.append(entry);
            files.insert(fullPath, location);
        }
    }

    return !entries.isEmpty();
}

// ---------------------------------------------------------------------------
// Header parsing.
// ---------------------------------------------------------------------------
bool parseMainHead(const QByteArray &head, Geometry &geo, QString *error)
{
    if(head.size() < 49)
    {
        setError(error, QStringLiteral("WOLF archive header is truncated"));
        return false;
    }

    Reader reader(head);
    reader.u16(); // "DX", checked by the caller
    const quint16 version = reader.u16();
    const quint32 headSize = reader.u32();
    const quint64 dataStart = reader.u64();
    const quint64 nameTable = reader.u64();
    const quint64 fileTable = reader.u64();
    const quint64 dirTable = reader.u64();
    reader.u32(); // CharCodeFormat
    const quint32 flags = reader.u32();
    const quint8 huffmanKb = reader.u8();
    if(!reader.ok())
    {
        setError(error, QStringLiteral("WOLF archive header is truncated"));
        return false;
    }

    if(version != 8)
    {
        setError(error, QStringLiteral("unsupported WOLF archive version %1").arg(version));
        return false;
    }

    const quint32 cryptVersion = flags >> 16;
    if((cryptVersion >= 350 && cryptVersion < 1000) || cryptVersion >= 1010
       || cryptVersion == 0x64 || cryptVersion == 0xC8)
    {
        setError(error,
                 QStringLiteral("WOLF archive uses an unsupported encryption (crypt version %1)")
                         .arg(cryptVersion));
        return false;
    }

    const qint64 archiveSize = geo.archiveSize;
    // HeadSize is the decoded index size; with a compressed index the stored
    // region (everything from NameTable to EOF) is smaller than that, so only
    // the table offsets are range checked here.
    if(headSize == 0 || qint64(headSize) > kMaxIndexBytes
       || nameTable < quint64(kHeadBytes) || nameTable >= quint64(archiveSize)
       || dataStart < quint64(kHeadBytes) || dataStart > nameTable
       || fileTable > quint64(headSize) || dirTable < fileTable
       || dirTable > quint64(headSize))
    {
        setError(error, QStringLiteral("WOLF archive index is corrupted"));
        return false;
    }

    geo.version = version;
    geo.cryptVersion = cryptVersion;
    geo.headSize = qint64(headSize);
    geo.dataStart = qint64(dataStart);
    geo.nameTable = qint64(nameTable);
    geo.fileTableOffset = qint64(fileTable);
    geo.dirTableOffset = qint64(dirTable);
    geo.fileHeadBytes = kFileHeadBytes;
    geo.dirBytes = kDirBytes;
    geo.noKey = (flags & kFlagNoKey) != 0;
    geo.noHeadPress = (flags & kFlagNoHeadPress) != 0;
    geo.huffmanKb = huffmanKb;
    return true;
}

bool parseLegacyHead(const QByteArray &head, Geometry &geo)
{
    Reader reader(head);
    reader.u16(); // "DX"
    const quint16 version = reader.u16();
    if(version != 5 && version != 6)
        return false;

    qint64 headSize = 0;
    qint64 dataStart = 0;
    qint64 nameTable = 0;
    qint64 fileTable = 0;
    qint64 dirTable = 0;
    if(version >= 6)
    {
        headSize = qint64(reader.u32());
        dataStart = qint64(reader.u64());
        nameTable = qint64(reader.u64());
        fileTable = qint64(reader.u64());
        dirTable = qint64(reader.u64());
        geo.fileHeadBytes = kFileHeadBytesVer6;
        geo.dirBytes = kDirBytes;
    }
    else
    {
        headSize = qint64(reader.u32());
        dataStart = qint64(reader.u32());
        nameTable = qint64(reader.u32());
        fileTable = qint64(reader.u32());
        dirTable = qint64(reader.u32());
        geo.fileHeadBytes = kFileHeadBytesVer5;
        geo.dirBytes = kDirBytesVer5;
    }
    if(!reader.ok())
        return false;

    if(headSize <= 0 || headSize > kMaxIndexBytes)
        return false;
    if(nameTable < kHeadBytesVer5 || nameTable > geo.archiveSize)
        return false;
    if(headSize > geo.archiveSize - nameTable)
        return false;
    if(dataStart < kHeadBytesVer5 || dataStart > nameTable)
        return false;
    if(fileTable < 0 || fileTable > headSize || dirTable < fileTable || dirTable > headSize)
        return false;

    geo.version = version;
    geo.headSize = headSize;
    geo.dataStart = dataStart;
    geo.nameTable = nameTable;
    geo.fileTableOffset = fileTable;
    geo.dirTableOffset = dirTable;
    geo.noKey = false;
    geo.noHeadPress = true; // legacy index packs are stored without LZ/Huffman
    geo.huffmanKb = 0xff;
    return true;
}

// ---------------------------------------------------------------------------
// The archive itself.
// ---------------------------------------------------------------------------
class WolfArchive : public Archive
{
public:
    bool open(const QString &path, const QByteArray &memoryData, QString *error);

    const QVector<Entry> &entries() const override { return mEntries; }

    bool find(const QString &name, Entry &entry) const override
    {
        const int index = mIndex.value(name, -1);
        if(index < 0)
            return false;
        entry = mEntries.at(index);
        return true;
    }

    QByteArray readData(const Entry &entry) const override;

    bool isEncrypted() const override { return mEncrypted; }

private:
    bool openMain(const QByteArray &head, QString *error);
    bool openLegacy(const QByteArray &head, QString *error);
    void wolfBodyCrypt(quint8 *data, qint64 length, qint64 absOffset) const;
    bool decodeMainPack(const Geometry &geo, QByteArray &pack) const;
    bool decodeLegacyPack(const Geometry &geo, QByteArray &pack) const;
    bool tryMainPassword(const Geometry &base, const QByteArray &password,
                         QVector<Entry> &entries, QHash<QString, FileLoc> &files) const;
    void adopt(const Geometry &geo, const QVector<Entry> &entries,
               const QHash<QString, FileLoc> &files);

    ArchiveIo mIo;
    QVector<Entry> mEntries;
    QHash<QString, int> mIndex;
    QHash<QString, FileLoc> mFiles;
    qint64 mArchiveSize = 0;
    quint8 mHuffmanKb = 0xff;
    // wolf-crypt (crypt version 331 - 349): the password sits in DARC_HEAD and
    // drives a modified AES-128 CTR stream plus the 768 byte XOR table.
    bool mNewCrypt = false;
    QByteArray mSpecialKey;
    QByteArray mRoundKey;   // 176 byte AES schedule followed by the 16 byte IV
    QByteArray mOtherKey;   // 768 byte table used by the pre-AES body XOR
    QByteArray mBodyStream; // AES keystream for archive bytes [64, 64 + 0x400)
    bool mEncrypted = false;
    QString mPath;
};

void WolfArchive::adopt(const Geometry &geo, const QVector<Entry> &entries,
                        const QHash<QString, FileLoc> &files)
{
    mEntries = entries;
    mFiles = files;
    mHuffmanKb = geo.huffmanKb;
    mIndex.clear();
    mIndex.reserve(mEntries.size());
    for(int i = 0; i < mEntries.size(); ++i)
    {
        if(!mIndex.contains(mEntries.at(i).name))
            mIndex.insert(mEntries.at(i).name, i);
    }
}

// DXArchive passes start=64, end=FileSize-64 to initWolfCrypt(), which only
// covers the byte range [64, FileSize-64) - the trailing 64 bytes are left
// untouched by the body pass.
void WolfArchive::wolfBodyCrypt(quint8 *data, qint64 length, qint64 absOffset) const
{
    if(length <= 0 || mOtherKey.size() < 768)
        return;
    const qint64 from = qMax(absOffset, qint64(kHeadBytes));
    const qint64 to = qMin(absOffset + length, mArchiveSize - kHeadBytes);
    if(to > from)
        wolfCryptXor(data + (from - absOffset), to - from, from, mOtherKey);
}

bool WolfArchive::decodeMainPack(const Geometry &geo, QByteArray &pack) const
{
    if(geo.nameTable < 0 || geo.headSize <= 0 || geo.headSize > kMaxIndexBytes)
        return false;
    if(geo.nameTable >= mArchiveSize)
        return false;

    // The compressed index sits at the end of the archive and spans everything
    // up to EOF (DXArchive.cpp:2870); an uncompressed index is HeadSize bytes.
    const bool compressedIndex = !geo.noHeadPress;
    const qint64 packStart = geo.nameTable;
    const qint64 packSize = compressedIndex ? (mArchiveSize - geo.nameTable) : geo.headSize;
    if(packSize <= 0 || packSize > kMaxCompressedIndex)
        return false;

    QByteArray data = mIo.readAt(packStart, packSize);
    if(qint64(data.size()) != packSize)
        return false;

    if(mNewCrypt)
    {
        quint8 *bytes = reinterpret_cast<quint8 *>(data.data());
        // DXArchive (2776-2846) XORs the body with the "other" key stream at
        // the absolute file position, then runs the AES-CTR pass over the
        // index region (whose keystream continues after the 0x400 byte body
        // prefix), and finally the regular key conversion at position 0.
        wolfBodyCrypt(bytes, packSize, packStart);
        wolfAesCtrX(bytes, packSize,
                    reinterpret_cast<const quint8 *>(mRoundKey.constData()), 0x400);
        wolfCryptXor(bytes, packSize, 0, mSpecialKey);
    }
    else if(!geo.noKey)
    {
        keyConv(data, 0, geo.key);
    }
    else
    {
        // Nothing to undo.
    }

    if(!compressedIndex)
    {
        pack = data;
        return !pack.isEmpty();
    }

    QByteArray lz;
    if(!huffmanDecode(data, 2 * geo.headSize + 4096, lz))
        return false;
    if(!lzDecode(lz, geo.headSize, pack))
        return false;
    if(qint64(pack.size()) != geo.headSize)
        return false;

    return !pack.isEmpty();
}

bool WolfArchive::decodeLegacyPack(const Geometry &geo, QByteArray &pack) const
{
    if(geo.headSize <= 0 || geo.headSize > kMaxIndexBytes)
        return false;
    if(geo.nameTable < 0 || geo.nameTable > mArchiveSize)
        return false;
    if(geo.headSize > mArchiveSize - geo.nameTable)
        return false;
    pack = mIo.readAt(geo.nameTable, geo.headSize);
    if(qint64(pack.size()) != geo.headSize)
        return false;
    keyConv(pack, 0, geo.key);
    return !pack.isEmpty();
}

bool WolfArchive::tryMainPassword(const Geometry &base, const QByteArray &password,
                                  QVector<Entry> &entries,
                                  QHash<QString, FileLoc> &files) const
{
    // DXArchive::DecodeArchive cuts the password down to 63 bytes before it is
    // fed to KeyCreate, and the same buffer is used as the per file key prefix.
    const QByteArray pwd = password.left(63);
    Geometry geo = base;
    geo.key = geo.noKey ? QByteArray() : mainKey(pwd);

    QByteArray pack;
    if(!decodeMainPack(geo, pack))
        return false;
    return buildIndex(pack, geo, true, pwd, entries, files);
}

bool WolfArchive::openMain(const QByteArray &head, QString *error)
{
    Geometry base;
    base.archiveSize = mArchiveSize;

    // wolf-crypt (WOLF 3.31+) masks the address fields of DARC_HEAD with a
    // MSVC rand() stream and keeps the encryption password in Head.Reserve.
    QByteArray work = head;
    const quint32 cryptVersion = head.size() >= 0x30 ? readU32(head, 0x2C) >> 16 : 0;
    if(cryptVersion >= 331 && cryptVersion < 350 && head.size() >= kHeadBytes)
    {
        const QByteArray password = head.mid(0x31, 15);
        cryptAddresses(work, password);
        mNewCrypt = true;
        mSpecialKey = wolfSpecialKey(password);
        mRoundKey = QByteArray(192, '\0');
        wolfInitAes128(reinterpret_cast<quint8 *>(mRoundKey.data()),
                       reinterpret_cast<const quint8 *>(password.constData()));
        // DXArchive first runs AES-CTR over archive bytes [64, 64 + 0x400);
        // keep that keystream because payloads may overlap the region.
        mBodyStream = QByteArray(0x400, '\0');
        wolfAesCtrX(reinterpret_cast<quint8 *>(mBodyStream.data()), mBodyStream.size(),
                    reinterpret_cast<const quint8 *>(mRoundKey.constData()), 0);
        mOtherKey = wolfOtherKey(password, wolf331KeyString());
    }

    if(!parseMainHead(work, base, error))
        return false;

    QVector<QByteArray> tried;
    if(base.noKey)
    {
        QVector<Entry> entries;
        QHash<QString, FileLoc> files;
        if(tryMainPassword(base, QByteArray(), entries, files))
        {
            adopt(base, entries, files);
            return true;
        }
    }
    else
    {
        tried.append(QByteArray());                    // "DXLIBARC"
        tried.append(QByteArray(kWolfDefaultKey));     // WOLF RPG Editor 2.225+

        // WOLF RPG Editor 3.00 / 3.14 ship binary key strings instead of a
        // readable password (WolfDec::DEFAULT_CRYPT_MODES, crypt version 0x12c
        // and 0x13a). The trailing zero of those tables is a C terminator and
        // is not part of the key string, so the arrays below stop before it.
        static const uchar kKey300[] = {
            0x0F, 0x53, 0xE1, 0x3E, 0x8E, 0xB5, 0x41, 0x91, 0x52, 0x16,
            0x55, 0xAE, 0x34, 0xC9, 0x8F, 0x79, 0x59, 0x2F, 0x59, 0x6B,
            0x95, 0x19, 0x9B, 0x1B, 0x35, 0x9A, 0x2F, 0xDE, 0xC9, 0x7C,
            0x12, 0x96, 0xC3, 0x14, 0xB5, 0x0F, 0x53, 0xE1, 0x3E, 0x8E
        };
        static const uchar kKey314[] = {
            0x31, 0xF9, 0x01, 0x36, 0xA3, 0xE3, 0x8D, 0x3C, 0x7B, 0xC3,
            0x7D, 0x25, 0xAD, 0x63, 0x28, 0x19, 0x1B, 0xF7, 0x8E, 0x6C,
            0xC4, 0xE5, 0xE2, 0x76, 0x82, 0xEA, 0x4F, 0xED, 0x61, 0xDA,
            0xE0, 0x44, 0x5B, 0xB6, 0x46, 0x3B, 0x06, 0xD5, 0xCE, 0xB6,
            0x78, 0x58, 0xD0, 0x7C, 0x82
        };
        if(base.cryptVersion == 0x12c)
            tried.append(QByteArray(reinterpret_cast<const char *>(kKey300), int(sizeof(kKey300))));
        else if(base.cryptVersion == 0x13a)
            tried.append(QByteArray(reinterpret_cast<const char *>(kKey314), int(sizeof(kKey314))));

        for(const QByteArray &password : tried)
        {
            QVector<Entry> entries;
            QHash<QString, FileLoc> files;
            if(tryMainPassword(base, password, entries, files))
            {
                if(!password.isEmpty())
                    mEncrypted = true;
                adopt(base, entries, files);
                return true;
            }
        }

        if(!mPath.isEmpty())
        {
            const QString password = Archive::requestPassword(
                        mPath, QStringLiteral("Enter the password for this WOLF RPG archive"));
            if(!password.isEmpty())
            {
                const QByteArray raw = password.toUtf8();
                if(!tried.contains(raw))
                {
                    QVector<Entry> entries;
                    QHash<QString, FileLoc> files;
                    if(tryMainPassword(base, raw, entries, files))
                    {
                        mEncrypted = true;
                        adopt(base, entries, files);
                        return true;
                    }
                }
                // The cached password did not work, ask again next time.
                Archive::forgetPassword(mPath);
            }
        }
    }

    setError(error,
             QStringLiteral("WOLF archive index is corrupted or uses an unknown password"));
    return false;
}

bool WolfArchive::openLegacy(const QByteArray &head, QString *error)
{
    const int kKnownKeyCount = 3;
    static const uchar kKnownKeys[kKnownKeyCount][12] = {
        {0x0f, 0x53, 0xe1, 0x3e, 0x04, 0x37, 0x12, 0x17, 0x60, 0x0f, 0x53, 0xe1},
        {0x4c, 0xd9, 0x2a, 0xb7, 0x28, 0x9b, 0xac, 0x07, 0x3e, 0x77, 0xec, 0x4c},
        {0x38, 0x50, 0x40, 0x28, 0x72, 0x4f, 0x21, 0x70, 0x3b, 0x73, 0x35, 0x38},
    };

    struct Candidate
    {
        QByteArray headKey; // empty: header is not encrypted
        QByteArray dataKey;
    };

    QVector<Candidate> candidates;
    QVector<QByteArray> seen;
    {
        // DXArchiveVer5/6::DecodeArchive retries with a raw all 0xff key when
        // the derived key does not turn the header into "DX".
        const QByteArray rawKey(12, char(0xff));
        Candidate plain;
        plain.headKey = rawKey;
        plain.dataKey = rawKey;
        candidates.append(plain);
        seen.append(rawKey);
    }
    for(int i = 0; i < kKnownKeyCount; ++i)
    {
        const QByteArray password(reinterpret_cast<const char *>(kKnownKeys[i]), 12);
        const QByteArray key = legacyKey(password);
        if(seen.contains(key))
            continue;
        Candidate candidate;
        candidate.headKey = key;
        candidate.dataKey = key;
        candidates.append(candidate);
        seen.append(key);
    }
    {
        const QByteArray key = legacyKey(QByteArray());
        if(!seen.contains(key))
        {
            Candidate candidate;
            candidate.headKey = key;
            candidate.dataKey = key;
            candidates.append(candidate);
            seen.append(key);
        }
    }

    for(const Candidate &candidate : candidates)
    {
        QByteArray decoded = head.left(kHeadBytes);
        if(!candidate.headKey.isEmpty())
            keyConv(decoded, 0, candidate.headKey);
        if(readU16(decoded, 0) != 0x5844)
            continue;

        Geometry geo;
        geo.archiveSize = mArchiveSize;
        geo.key = candidate.dataKey;
        if(!parseLegacyHead(decoded, geo))
            continue;

        QByteArray pack;
        if(!decodeLegacyPack(geo, pack))
            continue;

        QVector<Entry> entries;
        QHash<QString, FileLoc> files;
        if(!buildIndex(pack, geo, false, QByteArray(), entries, files))
            continue;

        adopt(geo, entries, files);
        return true;
    }

    if(readU16(head, 0) == 0x5844)
    {
        const quint16 version = readU16(head, 2);
        if(version == 5 || version == 6)
            setError(error, QStringLiteral("WOLF archive index is corrupted"));
        else
            setError(error, QStringLiteral("unsupported WOLF archive version %1").arg(version));
    }
    else
    {
        setError(error, QStringLiteral("not a WOLF RPG archive"));
    }
    return false;
}

bool WolfArchive::open(const QString &path, const QByteArray &memoryData, QString *error)
{
    mPath = path;
    mIo = ArchiveIo(path, memoryData);
    if(!mIo.isOpen())
    {
        setError(error, QStringLiteral("cannot open WOLF archive"));
        return false;
    }

    mArchiveSize = mIo.size();
    if(mArchiveSize < kHeadBytesVer5)
    {
        setError(error, QStringLiteral("not a WOLF RPG archive"));
        return false;
    }

    const QByteArray head = mIo.readAt(0, qMin<qint64>(kHeadBytes, mArchiveSize));
    if(head.size() < kHeadBytesVer5)
    {
        setError(error, QStringLiteral("not a WOLF RPG archive"));
        return false;
    }

    if(readU16(head, 0) == 0x5844)
    {
        const quint16 version = readU16(head, 2);
        if(version >= 7)
            return openMain(head, error);
    }
    return openLegacy(head, error);
}

QByteArray WolfArchive::readData(const Entry &entry) const
{
    QMutexLocker locker(&mReadMutex);
    if(entry.isDir)
        return QByteArray();
    const QHash<QString, FileLoc>::const_iterator it = mFiles.constFind(entry.name);
    if(it == mFiles.constEnd())
        return QByteArray();

    const FileLoc &loc = it.value();
    if(loc.size <= 0 || loc.size > kMaxEntryBytes || loc.storedSize < 0)
        return QByteArray();

    QByteArray stored = mIo.readAt(loc.offset, loc.storedSize);
    if(qint64(stored.size()) != loc.storedSize)
        return QByteArray();
    if(mNewCrypt)
    {
        quint8 *bytes = reinterpret_cast<quint8 *>(stored.data());

        // DXArchive loads the whole archive, XORs the body with the "other"
        // key stream at its absolute position and decrypts the first 0x400
        // bytes with AES-CTR (DXArchive.cpp:2795-2831).
        wolfBodyCrypt(bytes, loc.storedSize, loc.offset);

        const qint64 bodyStart = kHeadBytes;
        const qint64 bodyEnd = bodyStart + mBodyStream.size();
        const qint64 from = qMax(loc.offset, bodyStart);
        const qint64 to = qMin(loc.offset + loc.storedSize, bodyEnd);
        if(to > from)
            wolfAesCtrX(bytes + (from - loc.offset), to - from,
                        reinterpret_cast<const quint8 *>(mRoundKey.constData()),
                        quint64(from - bodyStart));

        // On top of that the per-file key conversion runs at the decoded size
        // (DXArchive::DirectoryDecode -> KeyConv(DataP, Size, DataSize, Key)).
        wolfCryptXor(bytes, loc.storedSize, loc.size, mSpecialKey);
    }
    else if(!loc.key.isEmpty())
    {
        keyConv(stored, loc.size, loc.key);
    }

    if(loc.huffSize < 0 && loc.pressSize < 0)
        return stored;

    QByteArray assembled;
    if(loc.huffSize >= 0)
    {
        if(loc.huffSize <= 0 || loc.huffSize > qint64(stored.size()))
            return QByteArray();
        const qint64 expected = loc.pressSize >= 0 ? loc.pressSize : loc.size;
        QByteArray first;
        if(!huffmanDecode(stored.left(int(loc.huffSize)), expected + 4096, first))
            return QByteArray();
        if(qint64(first.size()) == expected)
        {
            assembled = first;
        }
        else
        {
            // HuffmanEncodeKB split: the Huffman block holds the first and the
            // last KB * 1024 bytes, the untouched middle follows it on disk.
            const qint64 kb = mHuffmanKb == 0xff ? 0 : qint64(mHuffmanKb) * 1024;
            if(kb <= 0 || qint64(first.size()) != 2 * kb)
                return QByteArray();
            const qint64 middle = expected - 2 * kb;
            if(middle < 0 || loc.huffSize + middle > qint64(stored.size()))
                return QByteArray();
            assembled.reserve(int(expected));
            assembled.append(first.constData(), int(kb));
            assembled.append(stored.constData() + loc.huffSize, int(middle));
            assembled.append(first.constData() + int(kb), int(kb));
        }
    }
    else
    {
        assembled = stored;
    }

    if(loc.pressSize < 0)
    {
        if(qint64(assembled.size()) < loc.size)
            return QByteArray();
        assembled.truncate(int(loc.size));
        return assembled;
    }

    QByteArray output;
    if(!lzDecode(assembled, loc.size, output))
        return QByteArray();
    return output;
}

} // namespace

std::shared_ptr<Archive> openWolfArchive(const QString &path, const QByteArray &memoryData,
                                         QString *error)
{
    std::shared_ptr<WolfArchive> archive = std::make_shared<WolfArchive>();
    if(!archive->open(path, memoryData, error))
        return std::shared_ptr<Archive>();
    return archive;
}

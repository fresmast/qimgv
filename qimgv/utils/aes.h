#ifndef AES_H
#define AES_H

#include <QByteArray>
#include <QtGlobal>

// Minimal AES implementation used by the 7z and wolf decoders. The lookup
// tables are generated at runtime, so no static tables end up in the binary.
class Aes {
public:
    Aes() = default;
    explicit Aes(const QByteArray &key) { setKey(key); }

    // key must be 16, 24 or 32 bytes long.
    bool setKey(const QByteArray &key);
    bool isValid() const { return mRounds > 0; }

    void encryptBlock(const quint8 in[16], quint8 out[16]) const;
    void decryptBlock(const quint8 in[16], quint8 out[16]) const;

    // CBC helpers. cbcDecrypt returns an empty array when the key size or the
    // data length is invalid (data must be a multiple of 16 bytes).
    static QByteArray cbcDecrypt(const QByteArray &key, const QByteArray &iv, const QByteArray &data);
    static QByteArray cbcEncrypt(const QByteArray &key, const QByteArray &iv, const QByteArray &data);

    // CTR mode with a big endian 128 bit counter starting at startBlock.
    static QByteArray ctrCrypt(const QByteArray &key, const QByteArray &iv, const QByteArray &data,
                               quint64 startBlock = 0);

private:
    void addRoundKey(quint8 state[16], int round) const;

    int mRounds = 0;
    quint8 mRoundKeys[240] = {0};
};

#endif // AES_H

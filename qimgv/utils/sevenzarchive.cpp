#include "archive.h"
#include "aes.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QDebug>
#include <QFileInfo>
#include <QMutex>
#include <QMutexLocker>
#include <QVector>
#include <cstring>
#include <limits>

#include <lzma.h>
#include <zlib.h>

namespace {

const quint8 k7zSignature[6] = {'7', 'z', 0xBC, 0xAF, 0x27, 0x1C};

// Property ids used by the 7z header.
enum HeaderId : quint8 {
    kEnd = 0x00,
    kHeader = 0x01,
    kArchiveProperties = 0x02,
    kAdditionalStreamsInfo = 0x03,
    kMainStreamsInfo = 0x04,
    kFilesInfo = 0x05,
    kPackInfo = 0x06,
    kUnpackInfo = 0x07,
    kSubStreamsInfo = 0x08,
    kSize = 0x09,
    kCrc = 0x0A,
    kFolder = 0x0B,
    kCodersUnpackSize = 0x0C,
    kNumUnpackStream = 0x0D,
    kEmptyStream = 0x0E,
    kEmptyFile = 0x0F,
    kAnti = 0x10,
    kName = 0x11,
    kCTime = 0x12,
    kATime = 0x13,
    kMTime = 0x14,
    kWinAttributes = 0x15,
    kComment = 0x16,
    kEncodedHeader = 0x17,
    kStartPos = 0x18,
    kDummy = 0x19
};

// Compression method ids (big endian coder id without leading zero bytes).
const quint64 kMethodCopy = 0x00;
const quint64 kMethodDelta = 0x03;
const quint64 kMethodArm64 = 0x0A;
const quint64 kMethodRiscV = 0x0B;
const quint64 kMethodLzma2 = 0x21;
const quint64 kMethodLzma = 0x030101;
const quint64 kMethodBcjX86 = 0x03030103;
const quint64 kMethodPpc = 0x03030205;
const quint64 kMethodIa64 = 0x03030401;
const quint64 kMethodArm = 0x03030501;
const quint64 kMethodArmThumb = 0x03030701;
const quint64 kMethodSparc = 0x03030805;
const quint64 kMethodAes = 0x06F10701;

const qint64 kMaxHeaderSize = qint64(1) << 28;
const qint64 kMaxFolderSize = qint64(1) << 31;
const qint64 kMaxDecoderCache = qint64(512) << 20;

quint16 readU16(const char *data) {
    return quint16(quint8(data[0])) | quint16(quint8(data[1]) << 8);
}

quint32 readU32(const char *data) {
    return quint32(quint8(data[0])) | (quint32(quint8(data[1])) << 8)
            | (quint32(quint8(data[2])) << 16) | (quint32(quint8(data[3])) << 24);
}

quint64 readU64(const char *data) {
    quint64 value = 0;
    for(int i = 7; i >= 0; --i)
        value = (value << 8) | quint8(data[i]);
    return value;
}

quint32 crcOf(const QByteArray &data) {
    return quint32(crc32(0, reinterpret_cast<const Bytef *>(data.constData()),
                         uInt(data.size())));
}

quint32 crcOf(const quint8 *data, int size) {
    return quint32(crc32(0, reinterpret_cast<const Bytef *>(data), uInt(size)));
}

QDateTime fileTimeToDateTime(quint64 fileTime) {
    if(fileTime == 0)
        return QDateTime();
    const qint64 msecs = qint64(fileTime / 10000) - 11644473600000LL;
    if(msecs < -11644473600000LL)
        return QDateTime();
    return QDateTime::fromMSecsSinceEpoch(msecs);
}

// Bounds checked big and little endian reader over a header buffer.
class Reader {
public:
    Reader() = default;
    explicit Reader(const QByteArray &data) : mData(data) {}

    bool ok() const { return mOk; }
    bool atEnd() const { return mPos >= mData.size(); }
    qint64 remaining() const { return qMax(0, mData.size() - mPos); }
    quint8 peek() { return (mOk && remaining() > 0) ? quint8(mData.at(mPos)) : 0; }

    quint8 u8() {
        if(!mOk || remaining() < 1) {
            mOk = false;
            return 0;
        }
        return quint8(mData.at(mPos++));
    }

    quint16 u16() {
        if(!mOk || remaining() < 2) {
            mOk = false;
            return 0;
        }
        const quint16 value = readU16(mData.constData() + mPos);
        mPos += 2;
        return value;
    }

    quint32 u32() {
        if(!mOk || remaining() < 4) {
            mOk = false;
            return 0;
        }
        const quint32 value = readU32(mData.constData() + mPos);
        mPos += 4;
        return value;
    }

    quint64 u64() {
        if(!mOk || remaining() < 8) {
            mOk = false;
            return 0;
        }
        const quint64 value = readU64(mData.constData() + mPos);
        mPos += 8;
        return value;
    }

    // 7-Zip variable length number.
    quint64 number() {
        const quint8 first = u8();
        if(!mOk)
            return 0;
        if((first & 0x80) == 0)
            return first;
        quint64 value = u8();
        if(!mOk)
            return 0;
        for(int k = 1; k < 8; ++k) {
            const quint8 mask = quint8(0x80 >> k);
            if((first & mask) == 0) {
                value |= quint64(first & (mask - 1)) << (8 * k);
                return value;
            }
            const quint8 next = u8();
            if(!mOk)
                return 0;
            value |= quint64(next) << (8 * k);
        }
        return value;
    }

    QByteArray bytes(qint64 count) {
        if(!mOk || count < 0 || count > remaining()) {
            mOk = false;
            return QByteArray();
        }
        const QByteArray result = mData.mid(mPos, int(count));
        mPos += int(count);
        return result;
    }

    bool skip(qint64 count) {
        if(!mOk || count < 0 || count > remaining()) {
            mOk = false;
            return false;
        }
        mPos += int(count);
        return true;
    }

    QString utf16z() {
        QString result;
        for(int i = 0; i < 4096; ++i) {
            const quint16 unit = u16();
            if(!mOk)
                return QString();
            if(unit == 0)
                return result;
            result.append(QChar(unit));
        }
        mOk = false;
        return QString();
    }

    QString utf16(int units) {
        QString result;
        result.reserve(units);
        for(int i = 0; i < units; ++i) {
            const quint16 unit = u16();
            if(!mOk)
                return QString();
            result.append(QChar(unit));
        }
        return result;
    }

private:
    QByteArray mData;
    int mPos = 0;
    bool mOk = true;
};

struct Digests {
    QVector<quint8> defined;
    QVector<quint32> values;
};

bool readBitVector(Reader &r, qint64 count, QVector<quint8> &out) {
    if(count < 0 || count > 10000000) {
        return false;
    }
    out.resize(int(count));
    out.fill(0);
    const QByteArray bits = r.bytes((count + 7) / 8);
    if(!r.ok())
        return false;
    for(qint64 i = 0; i < count; ++i)
        out[int(i)] = quint8((quint8(bits.at(int(i >> 3))) >> (7 - (i & 7))) & 1);
    return true;
}

bool readDigests(Reader &r, qint64 count, Digests &out) {
    if(count < 0 || count > 10000000)
        return false;
    out.defined.resize(int(count));
    out.defined.fill(0);
    out.values.resize(int(count));
    out.values.fill(0);
    const quint8 allDefined = r.u8();
    if(!r.ok())
        return false;
    if(allDefined != 0) {
        out.defined.fill(1);
    } else {
        if(!readBitVector(r, count, out.defined))
            return false;
    }
    for(qint64 i = 0; i < count; ++i) {
        if(out.defined.at(int(i)))
            out.values[int(i)] = r.u32();
    }
    return r.ok();
}

struct Coder {
    quint64 method = 0;
    QByteArray props;
    quint64 numIn = 1;
    quint64 numOut = 1;
};

struct Bond {
    quint64 inIndex = 0;
    quint64 outIndex = 0;
};

struct SubStream {
    int folder = -1;
    qint64 offset = 0;
    qint64 size = 0;
    bool crcDefined = false;
    quint32 crc = 0;
};

struct Folder {
    QVector<Coder> coders;
    QVector<Bond> bonds;
    QVector<quint64> packedStreams;
    QVector<quint64> unpackSizes;
    quint64 unpackSize = 0;
    int numSubStreams = 1;
    QVector<SubStream> subs;
    bool crcDefined = false;
    quint32 crc = 0;
    bool encrypted = false;
};

struct StreamsInfo {
    quint64 packPos = 0;
    QVector<qint64> packSizes;
    QVector<Folder> folders;
};

struct SevenZFile {
    QString name;
    bool hasStream = false;
    bool isDir = false;
    bool isAnti = false;
    int subStream = -1;
    qint64 size = 0;
    QDateTime mtime;
};

bool parseFolder(Reader &r, Folder &folder) {
    const quint64 numCoders = r.number();
    if(!r.ok() || numCoders == 0 || numCoders > 64)
        return false;

    QVector<quint64> inBase;
    QVector<quint64> outBase;
    quint64 totalIn = 0;
    quint64 totalOut = 0;

    for(quint64 c = 0; c < numCoders; ++c) {
        const quint8 flags = r.u8();
        if(!r.ok() || (flags & 0xC0) != 0)
            return false;
        const int idSize = flags & 0x0F;
        if(idSize > 8)
            return false;
        const QByteArray idBytes = r.bytes(idSize);
        if(!r.ok())
            return false;

        Coder coder;
        for(int i = 0; i < idBytes.size(); ++i)
            coder.method = (coder.method << 8) | quint8(idBytes.at(i));
        if(flags & 0x10) {
            coder.numIn = r.number();
            coder.numOut = r.number();
            if(!r.ok() || coder.numIn == 0 || coder.numOut == 0)
                return false;
        }
        if(coder.numOut != 1)
            return false;
        if(flags & 0x20) {
            const quint64 propsSize = r.number();
            if(!r.ok() || propsSize > (1u << 20))
                return false;
            coder.props = r.bytes(qint64(propsSize));
            if(!r.ok())
                return false;
        }
        inBase.append(totalIn);
        outBase.append(totalOut);
        totalIn += coder.numIn;
        totalOut += coder.numOut;
        folder.coders.append(coder);
        if(coder.method == kMethodAes)
            folder.encrypted = true;
    }

    const quint64 numBonds = totalOut - 1;
    for(quint64 b = 0; b < numBonds; ++b) {
        Bond bond;
        bond.inIndex = r.number();
        bond.outIndex = r.number();
        if(!r.ok() || bond.inIndex >= totalIn || bond.outIndex >= totalOut)
            return false;
        folder.bonds.append(bond);
    }

    const quint64 numPacked = totalIn - numBonds;
    if(numPacked == 0)
        return false;
    if(numPacked == 1) {
        QVector<quint8> referenced(int(totalIn), 0);
        for(const Bond &bond : folder.bonds) {
            if(bond.inIndex < quint64(referenced.size()))
                referenced[int(bond.inIndex)] = 1;
        }
        int found = -1;
        for(int i = 0; i < referenced.size(); ++i) {
            if(!referenced.at(i)) {
                found = i;
                break;
            }
        }
        if(found < 0)
            return false;
        folder.packedStreams.append(quint64(found));
    } else {
        for(quint64 i = 0; i < numPacked; ++i) {
            const quint64 index = r.number();
            if(!r.ok() || index >= totalIn)
                return false;
            folder.packedStreams.append(index);
        }
    }
    return true;
}

bool parsePackInfo(Reader &r, StreamsInfo &info) {
    info.packPos = r.number();
    const quint64 numPackStreams = r.number();
    if(!r.ok() || numPackStreams > 1000000)
        return false;
    info.packSizes.resize(int(numPackStreams));
    info.packSizes.fill(0);

    while(true) {
        const quint8 id = r.u8();
        if(!r.ok())
            return false;
        if(id == kEnd)
            break;
        if(id == kSize) {
            for(quint64 i = 0; i < numPackStreams; ++i) {
                const quint64 size = r.number();
                if(!r.ok() || size > quint64(std::numeric_limits<qint64>::max()))
                    return false;
                info.packSizes[int(i)] = qint64(size);
            }
        } else if(id == kCrc) {
            Digests digests;
            if(!readDigests(r, qint64(numPackStreams), digests))
                return false;
        } else {
            const quint64 size = r.number();
            if(!r.skip(qint64(size)))
                return false;
        }
    }
    return true;
}

bool parseUnpackInfo(Reader &r, StreamsInfo &info) {
    if(r.u8() != kFolder)
        return false;
    const quint64 numFolders = r.number();
    if(!r.ok() || numFolders > 1000000)
        return false;
    if(r.u8() != 0) // external folder data is not supported
        return false;

    info.folders.resize(int(numFolders));
    for(quint64 i = 0; i < numFolders; ++i) {
        if(!parseFolder(r, info.folders[int(i)]))
            return false;
    }

    if(r.u8() != kCodersUnpackSize)
        return false;
    for(quint64 i = 0; i < numFolders; ++i) {
        Folder &folder = info.folders[int(i)];
        for(int c = 0; c < folder.coders.size(); ++c) {
            const quint64 size = r.number();
            if(!r.ok() || size > quint64(kMaxFolderSize))
                return false;
            folder.unpackSizes.append(size);
        }
        // The folder output is the stream that no bond consumes.
        int mainOut = -1;
        quint64 outBase = 0;
        for(int c = 0; c < folder.coders.size(); ++c) {
            bool consumed = false;
            for(const Bond &bond : folder.bonds) {
                if(bond.outIndex == outBase + folder.coders.at(c).numOut - 1) {
                    consumed = true;
                    break;
                }
            }
            if(!consumed) {
                mainOut = int(outBase + folder.coders.at(c).numOut - 1);
                break;
            }
            outBase += folder.coders.at(c).numOut;
        }
        if(mainOut < 0 || mainOut >= folder.unpackSizes.size())
            return false;
        folder.unpackSize = folder.unpackSizes.at(mainOut);
    }

    while(true) {
        const quint8 id = r.u8();
        if(!r.ok())
            return false;
        if(id == kEnd)
            break;
        if(id == kCrc) {
            Digests digests;
            if(!readDigests(r, qint64(numFolders), digests))
                return false;
            for(quint64 i = 0; i < numFolders; ++i) {
                Folder &folder = info.folders[int(i)];
                folder.crcDefined = digests.defined.at(int(i)) != 0;
                folder.crc = digests.values.at(int(i));
            }
        } else {
            const quint64 size = r.number();
            if(!r.skip(qint64(size)))
                return false;
        }
    }
    return true;
}

bool parseSubStreamsInfo(Reader &r, StreamsInfo &info) {
    QVector<quint64> numStreams(info.folders.size(), 1);
    QVector<QVector<quint64>> sizes(info.folders.size());
    Digests digests;
    bool haveDigests = false;

    while(true) {
        const quint8 id = r.u8();
        if(!r.ok())
            return false;
        if(id == kEnd)
            break;
        if(id == kNumUnpackStream) {
            for(int f = 0; f < info.folders.size(); ++f) {
                const quint64 count = r.number();
                if(!r.ok() || count > 1000000)
                    return false;
                numStreams[f] = count;
            }
        } else if(id == kSize) {
            for(int f = 0; f < info.folders.size(); ++f) {
                if(numStreams.at(f) <= 1)
                    continue;
                QVector<quint64> parts;
                for(quint64 i = 0; i + 1 < numStreams.at(f); ++i) {
                    const quint64 size = r.number();
                    if(!r.ok() || size > quint64(kMaxFolderSize))
                        return false;
                    parts.append(size);
                }
                sizes[f] = parts;
            }
        } else if(id == kCrc) {
            qint64 digestCount = 0;
            for(int f = 0; f < info.folders.size(); ++f) {
                const quint64 count = numStreams.at(f);
                if(count == 1 && info.folders.at(f).crcDefined)
                    continue;
                digestCount += qint64(count);
            }
            if(!readDigests(r, digestCount, digests))
                return false;
            haveDigests = true;
        } else {
            const quint64 size = r.number();
            if(!r.skip(qint64(size)))
                return false;
        }
    }

    int digestCursor = 0;
    for(int f = 0; f < info.folders.size(); ++f) {
        Folder &folder = info.folders[f];
        const quint64 count = numStreams.at(f);
        QVector<quint64> parts = sizes.value(f);
        qint64 sum = 0;
        for(quint64 part : parts)
            sum += qint64(part);
        if(count == 1) {
            parts = QVector<quint64>{folder.unpackSize};
        } else if(count > 1) {
            if(sum > qint64(folder.unpackSize))
                return false;
            parts.append(folder.unpackSize - quint64(sum));
        }
        qint64 offset = 0;
        for(quint64 i = 0; i < count; ++i) {
            SubStream sub;
            sub.folder = f;
            sub.offset = offset;
            sub.size = qint64(parts.value(int(i)));
            if(count == 1 && folder.crcDefined) {
                sub.crcDefined = true;
                sub.crc = folder.crc;
            } else if(haveDigests && digestCursor < digests.defined.size()) {
                sub.crcDefined = digests.defined.at(digestCursor) != 0;
                sub.crc = digests.values.at(digestCursor);
                ++digestCursor;
            }
            folder.subs.append(sub);
            offset += sub.size;
        }
        folder.numSubStreams = int(count);
    }
    return true;
}

bool parseStreamsInfo(Reader &r, StreamsInfo &info) {
    while(true) {
        const quint8 id = r.u8();
        if(!r.ok())
            return false;
        if(id == kEnd)
            break;
        if(id == kPackInfo) {
            if(!parsePackInfo(r, info))
                return false;
        } else if(id == kUnpackInfo) {
            if(!parseUnpackInfo(r, info))
                return false;
        } else if(id == kSubStreamsInfo) {
            if(!parseSubStreamsInfo(r, info))
                return false;
        } else {
            const quint64 size = r.number();
            if(!r.skip(qint64(size)))
                return false;
        }
    }

    // StreamsInfo without SubStreamsInfo means one substream per folder.
    if(info.folders.isEmpty())
        return true;
    bool haveSubs = false;
    for(const Folder &folder : info.folders) {
        if(!folder.subs.isEmpty()) {
            haveSubs = true;
            break;
        }
    }
    if(!haveSubs) {
        for(int f = 0; f < info.folders.size(); ++f) {
            Folder &folder = info.folders[f];
            SubStream sub;
            sub.folder = f;
            sub.offset = 0;
            sub.size = qint64(folder.unpackSize);
            sub.crcDefined = folder.crcDefined;
            sub.crc = folder.crc;
            folder.subs.append(sub);
            folder.numSubStreams = 1;
        }
    }
    return true;
}

lzma_vli mapMethod(quint64 method) {
    switch(method) {
    case kMethodLzma2: return LZMA_FILTER_LZMA2;
    case kMethodLzma: return LZMA_FILTER_LZMA1EXT;
    case kMethodDelta: return LZMA_FILTER_DELTA;
    case kMethodBcjX86: return LZMA_FILTER_X86;
    case kMethodPpc: return LZMA_FILTER_POWERPC;
    case kMethodIa64: return LZMA_FILTER_IA64;
    case kMethodArm: return LZMA_FILTER_ARM;
    case kMethodArmThumb: return LZMA_FILTER_ARMTHUMB;
    case kMethodSparc: return LZMA_FILTER_SPARC;
    case kMethodArm64: return LZMA_FILTER_ARM64;
    case kMethodRiscV: return LZMA_FILTER_RISCV;
    default: return LZMA_VLI_UNKNOWN;
    }
}

bool deriveKeys(const QByteArray &props, const QString &password, QByteArray &key, QByteArray &iv,
                QString *error) {
    if(props.isEmpty()) {
        *error = QStringLiteral("7z AES properties are empty");
        return false;
    }
    const quint8 first = quint8(props.at(0));
    const int cycles = first & 0x3F;
    QByteArray salt;
    QByteArray ivBytes;
    if((first & 0xC0) == 0) {
        if(props.size() != 1) {
            *error = QStringLiteral("7z AES properties are invalid");
            return false;
        }
    } else {
        if(props.size() < 2) {
            *error = QStringLiteral("7z AES properties are truncated");
            return false;
        }
        const quint8 second = quint8(props.at(1));
        const int saltSize = ((first >> 7) & 1) + (second >> 4);
        const int ivSize = ((first >> 6) & 1) + (second & 0x0F);
        if(saltSize > 16 || ivSize > 16 || props.size() != 2 + saltSize + ivSize) {
            *error = QStringLiteral("7z AES properties are invalid");
            return false;
        }
        salt = props.mid(2, saltSize);
        ivBytes = props.mid(2 + saltSize, ivSize);
    }
    if(cycles > 24 && cycles != 0x3F) {
        *error = QStringLiteral("7z AES cycle count is unsupported");
        return false;
    }

    const QString utf16Password = password;
    const QByteArray pwd(reinterpret_cast<const char *>(utf16Password.utf16()),
                         utf16Password.size() * 2);

    if(cycles == 0x3F) {
        QByteArray material = salt + pwd;
        key = material.left(32);
        key.resize(32);
    } else {
        const quint32 rounds = quint32(1) << cycles;
        QCryptographicHash hash(QCryptographicHash::Sha256);
        QByteArray buffer;
        buffer.reserve(salt.size() + pwd.size() + 8);
        // One running digest over all rounds; the final state is the key.
        for(quint32 i = 0; i < rounds; ++i) {
            buffer.clear();
            buffer.append(salt);
            buffer.append(pwd);
            const quint64 counter = i;
            for(int b = 0; b < 8; ++b)
                buffer.append(char(quint8(counter >> (8 * b))));
            hash.addData(buffer);
        }
        key = hash.result();
    }

    iv = ivBytes;
    iv.resize(16);
    return true;
}

} // namespace

class SevenZArchive : public Archive {
public:
    SevenZArchive(const QString &path, const QByteArray &memoryData)
        : mIo(path, memoryData)
        , mPath(path) {}

    bool load(QString *error);

    const QVector<Entry> &entries() const override { return mEntries; }

    bool find(const QString &name, Entry &entry) const override {
        const int index = mIndex.value(name, -1);
        if(index < 0)
            return false;
        entry = mEntries.at(index);
        return true;
    }

    QByteArray readData(const Entry &entry) const override;

    bool isEncrypted() const override {
        for(const Folder &folder : mStreams.folders) {
            if(folder.encrypted)
                return true;
        }
        return mHeaderEncrypted;
    }

private:
    bool parseHeaderData(const QByteArray &header, QString *error);
    bool parseFilesInfo(Reader &r, QVector<SevenZFile> &files, QString *error);
    bool ensureFolderDecoded(int index, QByteArray &out, QString *error) const;
    bool decodeFolderData(const Folder &folder, const QByteArray &packed, const QString &password,
                          QByteArray &out, QString *error) const;

    ArchiveIo mIo;
    QString mPath;
    QVector<Entry> mEntries;
    QHash<QString, int> mIndex;
    QVector<SevenZFile> mFiles;
    QVector<SubStream> mSubStreams;
    StreamsInfo mStreams;
    QVector<qint64> mPackOffsets;
    mutable QHash<int, QByteArray> mDecodedCache;
    mutable qint64 mCachedBytes = 0;
    mutable QMutex mMutex;
    mutable QString mPassword;
    bool mHeaderEncrypted = false;
};

bool SevenZArchive::load(QString *error) {
    if(!mIo.isOpen()) {
        *error = QStringLiteral("cannot open archive");
        return false;
    }
    if(mIo.size() < 32) {
        *error = QStringLiteral("archive is truncated");
        return false;
    }
    const QByteArray start = mIo.readAt(0, 32);
    if(start.size() != 32) {
        *error = QStringLiteral("archive is truncated");
        return false;
    }
    if(std::memcmp(start.constData(), k7zSignature, 6) != 0) {
        *error = QStringLiteral("not a 7z archive");
        return false;
    }
    if(crcOf(reinterpret_cast<const quint8 *>(start.constData()) + 12, 20) != readU32(start.constData() + 8)) {
        *error = QStringLiteral("7z start header is corrupt");
        return false;
    }
    const quint64 nextOffset = readU64(start.constData() + 12);
    const quint64 nextSize = readU64(start.constData() + 20);
    const quint32 nextCrc = readU32(start.constData() + 28);
    if(nextSize == 0)
        return true;

    const quint64 fileSize = quint64(mIo.size());
    if(nextOffset > fileSize - 32 || nextSize > fileSize - 32 - nextOffset) {
        *error = QStringLiteral("7z header is out of range");
        return false;
    }
    if(nextSize > quint64(kMaxHeaderSize)) {
        *error = QStringLiteral("7z header is too large");
        return false;
    }
    QByteArray header;
    if(!mIo.readAt(qint64(32 + nextOffset), qint64(nextSize), header)) {
        *error = QStringLiteral("cannot read 7z header");
        return false;
    }
    if(crcOf(header) != nextCrc) {
        *error = QStringLiteral("7z header is corrupt");
        return false;
    }
    return parseHeaderData(header, error);
}

bool SevenZArchive::parseHeaderData(const QByteArray &header, QString *error) {
    Reader r(header);
    if(r.peek() == kEncodedHeader) {
        r.u8();
        StreamsInfo encoded;
        if(!parseStreamsInfo(r, encoded)) {
            *error = QStringLiteral("corrupt 7z encoded header");
            return false;
        }
        // Header encoding (compression) is the default; only the AES coder
        // means the header itself is encrypted.
        for(const Folder &folder : encoded.folders) {
            if(folder.encrypted)
                mHeaderEncrypted = true;
        }
        QVector<qint64> offsets;
        qint64 cursor = qint64(32 + encoded.packPos);
        for(qint64 size : encoded.packSizes) {
            offsets.append(cursor);
            cursor += size;
        }

        QByteArray decoded;
        for(int f = 0; f < encoded.folders.size(); ++f) {
            const Folder &folder = encoded.folders.at(f);
            if(folder.packedStreams.size() != 1) {
                *error = QStringLiteral("multi stream 7z header is unsupported");
                return false;
            }
            const quint64 packIndex = folder.packedStreams.first();
            if(packIndex >= quint64(encoded.packSizes.size())) {
                *error = QStringLiteral("corrupt 7z encoded header");
                return false;
            }
            QByteArray packed;
            if(!mIo.readAt(offsets.at(int(packIndex)), encoded.packSizes.at(int(packIndex)), packed)) {
                *error = QStringLiteral("cannot read 7z encoded header");
                return false;
            }
            QString decodeError;
            QByteArray part;
            QString password = folder.encrypted ? Archive::requestPassword(mPath, QString()) : QString();
            bool decodedOk = false;
            for(int attempt = 0; attempt < 3; ++attempt) {
                if(decodeFolderData(folder, packed, password, part, &decodeError)) {
                    decodedOk = true;
                    break;
                }
                if(!folder.encrypted || mPath.isEmpty())
                    break;
                Archive::forgetPassword(mPath);
                password = Archive::requestPassword(mPath, QStringLiteral("Incorrect password, please try again."));
                if(password.isEmpty())
                    break;
            }
            if(!decodedOk) {
                *error = decodeError.isEmpty()
                        ? QStringLiteral("cannot decode 7z header (wrong password?)")
                        : decodeError;
                return false;
            }
            if(decoded.size() + part.size() > kMaxHeaderSize) {
                *error = QStringLiteral("7z header is too large");
                return false;
            }
            decoded.append(part);
        }
        if(decoded.isEmpty() || quint8(decoded.at(0)) != kHeader) {
            *error = QStringLiteral("wrong password or corrupt 7z header");
            return false;
        }
        r = Reader(decoded);
        // The decoded header starts with kHeader; consume it below.
    }

    if(r.u8() != kHeader) {
        *error = QStringLiteral("7z header is corrupt");
        return false;
    }

    QVector<SevenZFile> files;
    bool haveStreams = false;
    while(true) {
        const quint8 id = r.u8();
        if(!r.ok()) {
            *error = QStringLiteral("7z header is truncated");
            return false;
        }
        if(id == kEnd)
            break;
        if(id == kArchiveProperties) {
            while(true) {
                const quint8 propertyId = r.u8();
                if(!r.ok())
                    return false;
                if(propertyId == kEnd)
                    break;
                if(!r.skip(qint64(r.number())))
                    return false;
            }
        } else if(id == kAdditionalStreamsInfo) {
            // Only used for external file names; parse and ignore.
            StreamsInfo additional;
            if(!parseStreamsInfo(r, additional)) {
                *error = QStringLiteral("corrupt 7z header");
                return false;
            }
        } else if(id == kMainStreamsInfo) {
            if(!parseStreamsInfo(r, mStreams)) {
                *error = QStringLiteral("corrupt 7z streams info");
                return false;
            }
            haveStreams = true;
            // FilesInfo follows MainStreamsInfo in the header and maps files to
            // substreams, so the table has to exist before parsing it.
            mSubStreams.clear();
            for(const Folder &folder : mStreams.folders) {
                for(const SubStream &sub : folder.subs)
                    mSubStreams.append(sub);
            }
        } else if(id == kFilesInfo) {
            if(!parseFilesInfo(r, files, error))
                return false;
        } else {
            *error = QStringLiteral("unexpected 7z header property");
            return false;
        }
    }

    if(!haveStreams) {
        mEntries.clear();
        return true;
    }

    // Pack stream offsets are relative to the byte after the start header.
    qint64 cursor = qint64(32 + mStreams.packPos);
    mPackOffsets.clear();
    for(qint64 size : mStreams.packSizes) {
        mPackOffsets.append(cursor);
        cursor += size;
    }

    mSubStreams.clear();
    for(int f = 0; f < mStreams.folders.size(); ++f) {
        const Folder &folder = mStreams.folders.at(f);
        for(const SubStream &sub : folder.subs)
            mSubStreams.append(sub);
    }

    return true;
}

bool SevenZArchive::parseFilesInfo(Reader &r, QVector<SevenZFile> &files, QString *error) {
    const quint64 count = r.number();
    if(!r.ok() || count > 10000000) {
        *error = QStringLiteral("7z file table is corrupt");
        return false;
    }
    const int numFiles = int(count);

    QVector<quint8> emptyStream;
    QVector<quint8> emptyFile;
    QVector<quint8> anti;
    QVector<quint32> attributes;
    QStringList names;
    QVector<QDateTime> mtimes;
    bool haveEmptyStream = false;
    bool haveAttributes = false;
    bool haveMTime = false;

    QByteArray emptyFilePayload;
    QByteArray antiPayload;

    while(true) {
        const quint8 id = r.u8();
        if(!r.ok()) {
            *error = QStringLiteral("7z file table is truncated");
            return false;
        }
        if(id == kEnd)
            break;
        const quint64 size = r.number();
        const QByteArray payload = r.bytes(qint64(size));
        if(!r.ok()) {
            *error = QStringLiteral("7z file table is truncated");
            return false;
        }
        Reader sub(payload);

        switch(id) {
        case kEmptyStream:
            if(!readBitVector(sub, numFiles, emptyStream)) {
                *error = QStringLiteral("corrupt 7z empty stream table");
                return false;
            }
            haveEmptyStream = true;
            break;
        case kEmptyFile:
            emptyFilePayload = payload;
            break;
        case kAnti:
            antiPayload = payload;
            break;
        case kName: {
            if(sub.u8() != 0) {
                *error = QStringLiteral("external 7z file names are unsupported");
                return false;
            }
            names.clear();
            names.reserve(numFiles);
            for(int i = 0; i < numFiles; ++i) {
                const QString name = sub.utf16z();
                if(!sub.ok()) {
                    *error = QStringLiteral("corrupt 7z file names");
                    return false;
                }
                names.append(name);
            }
            break;
        }
        case kMTime:
        case kCTime:
        case kATime: {
            const quint8 allDefined = sub.u8();
            QVector<quint8> defined;
            if(allDefined == 0) {
                if(!readBitVector(sub, numFiles, defined))
                    return false;
            }
            if(sub.u8() != 0) {
                *error = QStringLiteral("external 7z timestamps are unsupported");
                return false;
            }
            QVector<QDateTime> values(numFiles);
            for(int i = 0; i < numFiles; ++i) {
                const bool isDefined = (allDefined != 0) || (!defined.isEmpty() && defined.at(i) != 0);
                if(isDefined)
                    values[i] = fileTimeToDateTime(sub.u64());
            }
            if(!sub.ok()) {
                *error = QStringLiteral("corrupt 7z timestamps");
                return false;
            }
            if(id == kMTime) {
                mtimes = values;
                haveMTime = true;
            }
            break;
        }
        case kWinAttributes: {
            const quint8 allDefined = sub.u8();
            QVector<quint8> defined;
            if(allDefined == 0) {
                if(!readBitVector(sub, numFiles, defined))
                    return false;
            }
            if(sub.u8() != 0) {
                *error = QStringLiteral("external 7z attributes are unsupported");
                return false;
            }
            attributes.resize(numFiles);
            attributes.fill(0);
            for(int i = 0; i < numFiles; ++i) {
                const bool isDefined = (allDefined != 0) || (!defined.isEmpty() && defined.at(i) != 0);
                if(isDefined)
                    attributes[i] = sub.u32();
            }
            if(!sub.ok()) {
                *error = QStringLiteral("corrupt 7z attributes");
                return false;
            }
            haveAttributes = true;
            break;
        }
        case kStartPos:
        case kDummy:
        case kComment:
        default:
            break;
        }
    }

    if(names.size() != numFiles) {
        *error = QStringLiteral("7z archive has no file names");
        return false;
    }

    // The empty file and anti bit vectors are sized by the number of empty
    // streams, which is only known after the empty stream table was read.
    qint64 emptyCount = 0;
    if(haveEmptyStream) {
        for(int i = 0; i < numFiles; ++i)
            emptyCount += (emptyStream.at(i) != 0) ? 1 : 0;
    }
    if(!emptyFilePayload.isEmpty()) {
        Reader sub(emptyFilePayload);
        if(!readBitVector(sub, emptyCount, emptyFile)) {
            *error = QStringLiteral("corrupt 7z empty file table");
            return false;
        }
    }
    if(!antiPayload.isEmpty()) {
        Reader sub(antiPayload);
        if(!readBitVector(sub, emptyCount, anti)) {
            *error = QStringLiteral("corrupt 7z anti file table");
            return false;
        }
    }

    files.clear();
    files.reserve(numFiles);
    qint64 subCursor = 0;
    qint64 emptyCursor = 0;
    for(int i = 0; i < numFiles; ++i) {
        SevenZFile file;
        QString name = names.at(i);
        name.replace(QLatin1Char('\\'), QLatin1Char('/'));
        while(name.endsWith(QLatin1Char('/')))
            name.chop(1);
        if(name.isEmpty() || name == QLatin1String(".") || name.startsWith(QLatin1String("../")))
            continue;
        file.name = name;
        file.mtime = haveMTime ? mtimes.value(i) : QDateTime();

        const bool isEmptyStream = haveEmptyStream && emptyStream.at(i) != 0;
        if(isEmptyStream) {
            const bool isAnti = !anti.isEmpty() && anti.at(int(emptyCursor)) != 0;
            const bool isFile = !emptyFile.isEmpty() && emptyFile.at(int(emptyCursor)) != 0;
            ++emptyCursor;
            if(isAnti)
                continue;
            file.isDir = !isFile;
            file.size = 0;
        } else {
            if(subCursor >= mSubStreams.size()) {
                *error = QStringLiteral("7z file table does not match the streams");
                return false;
            }
            file.hasStream = true;
            file.subStream = int(subCursor);
            file.size = mSubStreams.at(int(subCursor)).size;
            ++subCursor;
        }
        if(haveAttributes && attributes.value(i) & 0x10)
            file.isDir = true;
        if(file.isDir)
            file.size = 0;
        files.append(file);
    }

    mFiles = files;
    mEntries.clear();
    mIndex.clear();
    mEntries.reserve(mFiles.size());
    for(int i = 0; i < mFiles.size(); ++i) {
        const SevenZFile &file = mFiles.at(i);
        if(mIndex.contains(file.name))
            continue;
        Entry entry;
        entry.name = file.name;
        entry.size = file.size;
        entry.isDir = file.isDir;
        entry.mtime = file.mtime;
        if(file.subStream >= 0 && file.subStream < mSubStreams.size()) {
            const SubStream &sub = mSubStreams.at(file.subStream);
            if(sub.crcDefined)
                entry.crc = sub.crc;
        }
        mIndex.insert(entry.name, mEntries.size());
        mEntries.append(entry);
    }
    return true;
}

QByteArray SevenZArchive::readData(const Entry &entry) const {
    const int index = mIndex.value(entry.name, -1);
    if(index < 0)
        return QByteArray();
    const SevenZFile &file = mFiles.at(mIndex.value(entry.name));
    if(file.isDir || !file.hasStream || file.subStream < 0 || file.size <= 0)
        return QByteArray();

    const SubStream &sub = mSubStreams.at(file.subStream);
    if(sub.folder < 0 || sub.folder >= mStreams.folders.size())
        return QByteArray();

    QByteArray folderData;
    QString error;
    if(!ensureFolderDecoded(sub.folder, folderData, &error)) {
        qDebug() << "SevenZArchive:" << error << mPath;
        return QByteArray();
    }
    if(sub.offset < 0 || sub.size < 0 || sub.offset + sub.size > folderData.size()) {
        qDebug() << "SevenZArchive: substream out of range" << mPath;
        return QByteArray();
    }
    const QByteArray data = folderData.mid(int(sub.offset), int(sub.size));
    if(sub.crcDefined && crcOf(data) != sub.crc) {
        qDebug() << "SevenZArchive: CRC mismatch" << mPath;
        return QByteArray();
    }
    return data;
}

bool SevenZArchive::ensureFolderDecoded(int index, QByteArray &out, QString *error) const {
    QMutexLocker locker(&mMutex);
    const auto it = mDecodedCache.constFind(index);
    if(it != mDecodedCache.constEnd()) {
        out = it.value();
        return true;
    }
    if(index < 0 || index >= mStreams.folders.size()) {
        *error = QStringLiteral("invalid 7z folder");
        return false;
    }
    const Folder &folder = mStreams.folders.at(index);
    if(folder.unpackSize > quint64(kMaxFolderSize)) {
        *error = QStringLiteral("7z folder is too large");
        return false;
    }
    if(folder.packedStreams.size() != 1) {
        *error = QStringLiteral("multi stream 7z folders are unsupported");
        return false;
    }
    const quint64 packIndex = folder.packedStreams.first();
    if(packIndex >= quint64(mPackOffsets.size())) {
        *error = QStringLiteral("corrupt 7z pack stream table");
        return false;
    }
    QByteArray packed;
    if(!mIo.readAt(mPackOffsets.at(int(packIndex)), mStreams.packSizes.at(int(packIndex)), packed)) {
        *error = QStringLiteral("cannot read 7z pack stream");
        return false;
    }

    QString password = mPassword;
    if(password.isEmpty())
        password = Archive::cachedPassword(mPath);
    QString decodeError;
    QByteArray data;
    for(int attempt = 0; attempt < 3; ++attempt) {
        if(decodeFolderData(folder, packed, password, data, &decodeError)) {
            mDecodedCache.insert(index, data);
            mCachedBytes += data.size();
            if(mCachedBytes > kMaxDecoderCache) {
                mDecodedCache.clear();
                mDecodedCache.insert(index, data);
                mCachedBytes = data.size();
            }
            out = data;
            return true;
        }
        if(!folder.encrypted || mPath.isEmpty())
            break;
        // Only discard a password we actually tried; the cached one may have
        // decrypted the header successfully.
        if(!password.isEmpty())
            Archive::forgetPassword(mPath);
        const QString next = Archive::requestPassword(mPath, QStringLiteral("Incorrect password, please try again."));
        if(next.isEmpty())
            break;
        password = next;
        mPassword = next;
    }
    *error = decodeError.isEmpty() ? QStringLiteral("cannot decode 7z folder") : decodeError;
    return false;
}

bool SevenZArchive::decodeFolderData(const Folder &folder, const QByteArray &packed,
                                     const QString &password, QByteArray &out,
                                     QString *error) const {
    const int coderCount = folder.coders.size();
    QVector<quint64> inBase(coderCount);
    QVector<quint64> outBase(coderCount);
    quint64 inTotal = 0;
    quint64 outTotal = 0;
    for(int i = 0; i < coderCount; ++i) {
        inBase[i] = inTotal;
        outBase[i] = outTotal;
        inTotal += folder.coders.at(i).numIn;
        outTotal += folder.coders.at(i).numOut;
    }

    // Build the decode chain starting from the packed stream.
    QVector<int> chain;
    QVector<quint8> used(coderCount, 0);
    quint64 next = folder.packedStreams.value(0);
    while(true) {
        int found = -1;
        for(int i = 0; i < coderCount; ++i) {
            if(inBase.at(i) <= next && next < inBase.at(i) + folder.coders.at(i).numIn) {
                found = i;
                break;
            }
        }
        if(found < 0 || used.at(found)) {
            *error = QStringLiteral("corrupt 7z coder chain");
            return false;
        }
        used[found] = 1;
        chain.append(found);
        const quint64 output = outBase.at(found);
        int bondIndex = -1;
        for(int b = 0; b < folder.bonds.size(); ++b) {
            if(folder.bonds.at(b).outIndex == output) {
                bondIndex = b;
                break;
            }
        }
        if(bondIndex < 0)
            break;
        next = folder.bonds.at(bondIndex).inIndex;
    }
    if(chain.size() != coderCount) {
        *error = QStringLiteral("unsupported 7z coder graph");
        return false;
    }

    QByteArray data = packed;
    int stage = 0;
    if(folder.coders.at(chain.first()).method == kMethodAes) {
        const Coder &aesCoder = folder.coders.at(chain.first());
        const quint64 aesUnpack = folder.unpackSizes.value(int(outBase.at(chain.first())));
        QByteArray key;
        QByteArray iv;
        if(!deriveKeys(aesCoder.props, password, key, iv, error))
            return false;
        if(data.size() % 16 != 0) {
            *error = QStringLiteral("encrypted 7z data is truncated");
            return false;
        }
        QByteArray plain = Aes::cbcDecrypt(key, iv, data);
        if(plain.size() != data.size()) {
            *error = QStringLiteral("cannot decrypt 7z data");
            return false;
        }
        if(quint64(plain.size()) < aesUnpack) {
            *error = QStringLiteral("wrong password or corrupt 7z data");
            return false;
        }
        plain.truncate(int(aesUnpack));
        data = plain;
        stage = 1;
    }

    if(folder.unpackSize == 0) {
        out.clear();
        return true;
    }

    if(stage < chain.size() && folder.coders.at(chain.at(stage)).method == kMethodCopy) {
        const quint64 expected = folder.unpackSizes.value(int(outBase.at(chain.at(stage))));
        if(quint64(data.size()) != expected) {
            *error = QStringLiteral("corrupt 7z copy stream");
            return false;
        }
        out = data;
        return true;
    }

    lzma_filter filters[10];
    std::memset(filters, 0, sizeof(filters));
    int filterCount = 0;
    bool filterOk = true;
    for(int k = chain.size() - 1; k >= stage; --k) {
        const Coder &coder = folder.coders.at(chain.at(k));
        const lzma_vli id = mapMethod(coder.method);
        if(id == LZMA_VLI_UNKNOWN) {
            *error = QStringLiteral("unsupported 7z compression method");
            filterOk = false;
            break;
        }
        filters[filterCount].id = id;
        if(lzma_properties_decode(&filters[filterCount], nullptr,
                                  reinterpret_cast<const uint8_t *>(coder.props.constData()),
                                  size_t(coder.props.size())) != LZMA_OK) {
            if(id == LZMA_FILTER_LZMA1EXT) {
                filters[filterCount].id = LZMA_FILTER_LZMA1;
                if(lzma_properties_decode(&filters[filterCount], nullptr,
                                          reinterpret_cast<const uint8_t *>(coder.props.constData()),
                                          size_t(coder.props.size())) != LZMA_OK) {
                    *error = QStringLiteral("invalid 7z LZMA properties");
                    filterOk = false;
                    break;
                }
                filters[filterCount].id = LZMA_FILTER_LZMA1EXT;
            } else {
                *error = QStringLiteral("invalid 7z coder properties");
                filterOk = false;
                break;
            }
        }
        if(filters[filterCount].id == LZMA_FILTER_LZMA1EXT
                && filters[filterCount].options != nullptr) {
            lzma_options_lzma *options = static_cast<lzma_options_lzma *>(filters[filterCount].options);
            const quint64 unpack = folder.unpackSizes.value(int(outBase.at(chain.at(k))));
            options->ext_size_low = quint32(unpack & 0xFFFFFFFFu);
            options->ext_size_high = quint32(unpack >> 32);
            options->ext_flags = LZMA_LZMA1EXT_ALLOW_EOPM;
        }
        ++filterCount;
    }
    filters[filterCount].id = LZMA_VLI_UNKNOWN;
    filters[filterCount].options = nullptr;

    if(!filterOk) {
        lzma_filters_free(filters, nullptr);
        return false;
    }

    out.resize(int(folder.unpackSize));
    lzma_stream stream = LZMA_STREAM_INIT;
    if(lzma_raw_decoder(&stream, filters) != LZMA_OK) {
        lzma_filters_free(filters, nullptr);
        *error = QStringLiteral("cannot start 7z decompressor");
        return false;
    }
    stream.next_in = reinterpret_cast<const uint8_t *>(data.constData());
    stream.avail_in = size_t(data.size());
    stream.next_out = reinterpret_cast<uint8_t *>(out.data());
    stream.avail_out = size_t(out.size());
    const lzma_ret ret = lzma_code(&stream, LZMA_FINISH);
    const bool done = (ret == LZMA_STREAM_END) || (ret == LZMA_OK && stream.avail_out == 0);
    lzma_end(&stream);
    lzma_filters_free(filters, nullptr);

    if(!done) {
        out.clear();
        *error = folder.encrypted ? QStringLiteral("wrong password or corrupt 7z data")
                                  : QStringLiteral("7z decompression failed");
        return false;
    }
    if(folder.crcDefined && crcOf(out) != folder.crc) {
        out.clear();
        *error = folder.encrypted ? QStringLiteral("wrong password or corrupt 7z data")
                                  : QStringLiteral("7z folder CRC mismatch");
        return false;
    }
    return true;
}

std::shared_ptr<Archive> open7zArchive(const QString &path, const QByteArray &memoryData,
                                       QString *error) {
    auto archive = std::make_shared<SevenZArchive>(path, memoryData);
    QString message;
    if(!archive->load(&message)) {
        if(error)
            *error = message;
        return nullptr;
    }
    return archive;
}
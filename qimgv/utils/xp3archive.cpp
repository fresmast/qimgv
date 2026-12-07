#include "archive.h"

#include <QDebug>
#include <QHash>

#include <zlib.h>

namespace {

quint32 rd32(const QByteArray &data, int pos)
{
    return quint32(quint8(data.at(pos)))
         | (quint32(quint8(data.at(pos + 1))) << 8)
         | (quint32(quint8(data.at(pos + 2))) << 16)
         | (quint32(quint8(data.at(pos + 3))) << 24);
}

quint64 rd64(const QByteArray &data, int pos)
{
    return quint64(rd32(data, pos)) | (quint64(rd32(data, pos + 4)) << 32);
}

// Bounds checked little endian reader over the (decoded) XP3 index.
class Cursor
{
public:
    explicit Cursor(const QByteArray &data) : mData(data) {}

    bool ok() const { return mOk; }
    int pos() const { return mPos; }
    void setPos(qint64 pos)
    {
        if(pos < 0 || pos > mData.size())
            mOk = false;
        else
            mPos = int(pos);
    }
    qint64 remaining() const { return mData.size() - mPos; }

    quint8 u8()
    {
        if(!mOk || mPos + 1 > mData.size())
        {
            mOk = false;
            return 0;
        }
        return quint8(mData.at(mPos++));
    }
    quint16 u16()
    {
        if(!mOk || mPos + 2 > mData.size())
        {
            mOk = false;
            return 0;
        }
        const quint16 value = quint16(quint8(mData.at(mPos)))
                            | (quint16(quint8(mData.at(mPos + 1))) << 8);
        mPos += 2;
        return value;
    }
    quint32 u32()
    {
        if(!mOk || mPos + 4 > mData.size())
        {
            mOk = false;
            return 0;
        }
        const quint32 value = rd32(mData, mPos);
        mPos += 4;
        return value;
    }
    quint64 u64()
    {
        if(!mOk || mPos + 8 > mData.size())
        {
            mOk = false;
            return 0;
        }
        const quint64 value = rd64(mData, mPos);
        mPos += 8;
        return value;
    }
    qint64 i64() { return qint64(u64()); }

    QByteArray bytes(int count)
    {
        if(!mOk || count < 0 || mPos + count > mData.size())
        {
            mOk = false;
            return QByteArray();
        }
        const QByteArray value = mData.mid(mPos, count);
        mPos += count;
        return value;
    }

private:
    const QByteArray &mData;
    int mPos = 0;
    bool mOk = true;
};

struct Segment
{
    qint64 offset = 0;
    qint64 size = 0;
    qint64 packedSize = 0;
    bool compressed = false;
};

// KiriKiri XP3 archive. Only unencrypted (NoCrypt) indexes and zlib packed
// entries are supported, which covers the vast majority of free games.
class Xp3Archive : public Archive
{
public:
    static std::shared_ptr<Xp3Archive> open(const QString &path, const QByteArray &memoryData,
                                            QString *error);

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

private:
    bool readIndex(const QByteArray &headerData);

    ArchiveIo mIo;
    QVector<Entry> mEntries;
    QHash<QString, int> mIndex;
    QHash<QString, QVector<Segment>> mSegments;
};

const QByteArray kXp3Magic = QByteArrayLiteral("XP3\r\n \n\x1a\x8b\x67\x01");

std::shared_ptr<Xp3Archive> Xp3Archive::open(const QString &path, const QByteArray &memoryData,
                                             QString *error)
{
    auto archive = std::make_shared<Xp3Archive>();
    archive->mIo = ArchiveIo(path, memoryData);
    ArchiveIo &io = archive->mIo;
    if(!io.isOpen() || io.size() < 0x13)
        return nullptr;

    const QByteArray head = io.readAt(0, 0x13);
    if(head.size() < 0x13 || !head.startsWith(kXp3Magic))
        return nullptr;

    qint64 dirOffset = qint64(rd64(head, 0x0b));
    if(dirOffset < 0x13 || dirOffset >= io.size())
        return nullptr;

    // Header type 1 stores two 64-bit sizes, so always read the larger header.
    QByteArray dirHead = io.readAt(dirOffset, 17);
    if(dirHead.size() < 9)
        return nullptr;
    if(rd32(dirHead, 0) == 0x80)
    {
        dirOffset = qint64(rd64(dirHead, 1));
        if(dirOffset < 0x13 || dirOffset >= io.size())
            return nullptr;
        dirHead = io.readAt(dirOffset, 0x11);
        if(dirHead.size() < 0x11)
            return nullptr;
    }

    const int headerType = quint8(dirHead.at(0));
    QByteArray headerData;
    if(headerType == 0)
    {
        const qint64 headerSize = qint64(rd64(dirHead, 1));
        if(headerSize <= 0 || headerSize > (64 << 20) || dirOffset + 9 + headerSize > io.size())
            return nullptr;
        headerData = io.readAt(dirOffset + 9, headerSize);
    }
    else if(headerType == 1)
    {
        const qint64 packedSize = qint64(rd64(dirHead, 1));
        const qint64 unpackedSize = qint64(rd64(dirHead, 9));
        if(packedSize <= 0 || packedSize > (64 << 20) || unpackedSize <= 0
           || unpackedSize > (256 << 20) || dirOffset + 17 + packedSize > io.size())
            return nullptr;
        const QByteArray packed = io.readAt(dirOffset + 17, packedSize);
        if(packed.size() != packedSize)
            return nullptr;
        headerData.resize(int(unpackedSize));
        uLongf destLength = uLongf(unpackedSize);
        if(uncompress(reinterpret_cast<Bytef *>(headerData.data()), &destLength,
                      reinterpret_cast<const Bytef *>(packed.constData()), uLong(packed.size())) != Z_OK
           || qint64(destLength) != unpackedSize)
            return nullptr;
    }
    else
    {
        return nullptr;
    }

    if(!archive->readIndex(headerData))
    {
        if(error)
            *error = QStringLiteral("XP3 archive has no readable entries");
        return nullptr;
    }
    return archive;
}

bool Xp3Archive::readIndex(const QByteArray &headerData)
{
    struct PendingEntry
    {
        Entry entry;
        QVector<Segment> segments;
        quint32 hash = 0;
        bool hasHash = false;
    };

    QVector<PendingEntry> pending;
    // "eliF" records map a 32 bit name hash to the real file name. KiriKiri
    // stores the hash in the "adlr" section and, for some games (for example
    // patch.xp3 of commercial titles), the name itself in the file record is
    // that hash rendered as hex.
    // The same hash may be shared by every record (some games store 0 in every
    // "adlr" section), in which case the names are matched positionally, so the
    // values are kept in insertion order per hash.
    QHash<quint32, QVector<QString> > filenameMap;
    QHash<quint32, int> filenameCursor;

    Cursor cursor(headerData);
    while(cursor.ok() && cursor.remaining() >= 12)
    {
        const quint32 signature = cursor.u32();
        const qint64 entrySize = cursor.i64();
        if(!cursor.ok() || entrySize < 0 || cursor.remaining() < entrySize)
            break;
        const qint64 entryEnd = cursor.pos() + entrySize;

        if(signature == 0x656C6946) // "File"
        {
            PendingEntry file;
            bool encrypted = false;
            qint64 fileSize = 0;
            qint64 packedSize = 0;

            while(cursor.ok() && cursor.pos() + 12 <= entryEnd)
            {
                const quint32 section = cursor.u32();
                qint64 sectionSize = cursor.i64();
                if(!cursor.ok())
                    break;
                if(sectionSize < 0 || cursor.pos() + sectionSize > entryEnd)
                {
                    if(section != 0x6f666e69) // "info" may carry a wrong size
                        break;
                    sectionSize = entryEnd - cursor.pos();
                }
                const qint64 sectionEnd = cursor.pos() + sectionSize;

                if(section == 0x6f666e69) // "info"
                {
                    // 0x80000000 is used by several overseas releases as a
                    // "protected index" marker even though the payload is plain,
                    // only the classic value 1 means the data is really ciphered.
                    encrypted = cursor.u32() == 1;
                    fileSize = cursor.i64();
                    packedSize = cursor.i64();
                    const qint16 nameLength = qint16(cursor.u16());
                    if(nameLength > 0 && nameLength <= 0x200 && cursor.remaining() >= nameLength * 2)
                    {
                        const QByteArray rawName = cursor.bytes(nameLength * 2);
                        file.entry.name = QString::fromUtf16(
                                    reinterpret_cast<const ushort *>(rawName.constData()),
                                    nameLength);
                    }
                }
                else if(section == 0x6d676573) // "segm"
                {
                    const qint64 count = sectionSize / 0x1c;
                    for(qint64 i = 0; i < count; ++i)
                    {
                        Segment segment;
                        segment.compressed = cursor.u32() != 0;
                        segment.offset = cursor.i64();
                        segment.size = cursor.i64();
                        segment.packedSize = cursor.i64();
                        if(!cursor.ok())
                            break;
                        file.segments.append(segment);
                    }
                }
                else if(section == 0x726c6461) // "adlr"
                {
                    if(sectionSize == 4)
                    {
                        file.hash = cursor.u32();
                        file.hasHash = true;
                    }
                }
                cursor.setPos(sectionEnd);
            }

            if(!encrypted && !file.segments.isEmpty())
            {
                file.entry.size = fileSize;
                file.entry.compressedSize = packedSize;
                file.entry.dataOffset = file.segments.first().offset;
                pending.append(file);
            }
        }
        else if(entrySize > 8)
        {
            // Signature 0x46696C65 ("eliF") plus u32 hash, int16 length and
            // UTF-16 name. GARbro treats every non-"File" record this way.
            const quint32 hash = cursor.u32();
            const qint16 nameLength = qint16(cursor.u16());
            if(cursor.ok() && nameLength > 0 && nameLength <= 0x100
               && cursor.remaining() >= nameLength * 2)
            {
                const QByteArray rawName = cursor.bytes(nameLength * 2);
                filenameMap[hash].append(QString::fromUtf16(
                                       reinterpret_cast<const ushort *>(rawName.constData()),
                                       nameLength));
            }
        }
        cursor.setPos(entryEnd);
    }

    for(PendingEntry &file : pending)
    {
        QString name = file.entry.name;
        if(file.hasHash)
        {
            const QVector<QString> &candidates = filenameMap[file.hash];
            if(!candidates.isEmpty())
            {
                const int index = qMin(filenameCursor.value(file.hash), candidates.size() - 1);
                filenameCursor[file.hash] = index + 1;
                name = candidates.at(index);
            }
        }
        if(name.isEmpty())
            continue;
        name.replace(QLatin1Char('\\'), QLatin1Char('/'));
        if(mIndex.contains(name))
            continue;
        file.entry.name = name;
        mIndex.insert(name, mEntries.size());
        mEntries.append(file.entry);
        mSegments.insert(name, file.segments);
    }
    return !mEntries.isEmpty();
}

QByteArray Xp3Archive::readData(const Entry &entry) const
{
    QMutexLocker locker(&mReadMutex);
    const QVector<Segment> segments = mSegments.value(entry.name);
    if(segments.isEmpty())
        return QByteArray();

    if(segments.size() == 1)
    {
        const Segment &segment = segments.first();
        const QByteArray packed = mIo.readAt(segment.offset, segment.compressed ? segment.packedSize
                                                                               : segment.size);
        if(!segment.compressed)
            return packed;
        QByteArray unpacked;
        unpacked.resize(int(segment.size));
        uLongf destLength = uLongf(segment.size);
        if(uncompress(reinterpret_cast<Bytef *>(unpacked.data()), &destLength,
                      reinterpret_cast<const Bytef *>(packed.constData()), uLong(packed.size())) != Z_OK)
            return QByteArray();
        unpacked.resize(int(destLength));
        return unpacked;
    }

    QByteArray result;
    result.reserve(int(entry.size));
    for(const Segment &segment : segments)
    {
        const QByteArray packed = mIo.readAt(segment.offset, segment.compressed ? segment.packedSize
                                                                               : segment.size);
        if(!segment.compressed)
        {
            result.append(packed);
            continue;
        }
        QByteArray unpacked;
        unpacked.resize(int(segment.size));
        uLongf destLength = uLongf(segment.size);
        if(uncompress(reinterpret_cast<Bytef *>(unpacked.data()), &destLength,
                      reinterpret_cast<const Bytef *>(packed.constData()), uLong(packed.size())) != Z_OK)
            return QByteArray();
        unpacked.resize(int(destLength));
        result.append(unpacked);
    }
    return result;
}

} // namespace

std::shared_ptr<Archive> openXp3Archive(const QString &path, const QByteArray &memoryData,
                                        QString *error)
{
    return Xp3Archive::open(path, memoryData, error);
}

#include "archive.h"

#include <QDebug>
#include <QHash>

namespace {

quint32 rd32(const QByteArray &data, int pos)
{
    return quint32(quint8(data.at(pos)))
         | (quint32(quint8(data.at(pos + 1))) << 8)
         | (quint32(quint8(data.at(pos + 2))) << 16)
         | (quint32(quint8(data.at(pos + 3))) << 24);
}

QString decodeName(const QByteArray &raw)
{
    QString name = QString::fromUtf8(raw.constData(), raw.size());
    if(name.contains(QChar::ReplacementCharacter))
        name = QString::fromLocal8Bit(raw.constData(), raw.size());
    name.replace(QLatin1Char('\\'), QLatin1Char('/'));
    return name;
}

// RPG Maker XP/VX/VX Ace archives ("RGSSAD"). Version 1 uses a running key
// generator for the index, versions 2 and 3 xor a fixed key. Some archives were
// repacked by Fux2Pack, which overwrites the 8 byte magic with "Fux2Pack" and
// stores the already derived key at offset 8 (see fsck2pack.py).
class RgssArchive : public Archive
{
public:
    static std::shared_ptr<RgssArchive> open(const QString &path, const QByteArray &memoryData,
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

    QByteArray readData(const Entry &entry) const override
    {
        QByteArray data = mIo.readAt(entry.dataOffset, entry.size);
        quint32 key = entry.key;
        if(mVersion1)
        {
            // Version 1 advances the generator after every byte.
            for(int i = 0; i < data.size(); ++i)
            {
                data[i] = char(quint8(data[i]) ^ quint8(key));
                key = key * 7u + 3u;
            }
            return data;
        }
        for(int i = 0; i < data.size(); ++i)
        {
            data[i] = char(quint8(data[i]) ^ quint8(key >> ((i & 3) * 8)));
            if((i & 3) == 3)
                key = key * 7u + 3u;
        }
        return data;
    }

private:
    bool readIndexV1();
    bool readIndexV3(quint32 key);

    ArchiveIo mIo;
    bool mVersion1 = false;
    QVector<Entry> mEntries;
    QHash<QString, int> mIndex;
};

std::shared_ptr<RgssArchive> RgssArchive::open(const QString &path, const QByteArray &memoryData,
                                               QString *error)
{
    auto archive = std::make_shared<RgssArchive>();
    archive->mIo = ArchiveIo(path, memoryData);
    ArchiveIo &io = archive->mIo;
    if(!io.isOpen() || io.size() < 12)
        return nullptr;

    const QByteArray head = io.readAt(0, 12);
    if(head.size() < 12)
        return nullptr;

    const bool fux2Pack = head.startsWith("Fux2Pack");
    if(!fux2Pack && !head.startsWith("RGSSAD\0"))
        return nullptr;

    bool ok = false;
    if(fux2Pack)
    {
        ok = archive->readIndexV3(rd32(head, 8));
    }
    else
    {
        const int version = quint8(head.at(7));
        if(version == 1)
        {
            archive->mVersion1 = true;
            ok = archive->readIndexV1();
        }
        else if(version == 2 || version == 3)
            ok = archive->readIndexV3(rd32(head, 8) * 9u + 3u);
    }

    if(!ok || archive->mEntries.isEmpty())
    {
        if(error)
            *error = QStringLiteral("unsupported or damaged RGSSAD archive");
        return nullptr;
    }
    return archive;
}

namespace {
// The version 1 key generator is the affine map x -> 7x + 3 (mod 2^32).
// Advancing it one step at a time over every data byte would be too slow for
// large archives; compose the map with itself instead.
quint32 advanceV1Key(quint32 seed, quint64 steps)
{
    quint32 mul = 7;
    quint32 add = 3;
    quint32 resultMul = 1;
    quint32 resultAdd = 0;
    while(steps)
    {
        if(steps & 1)
        {
            const quint32 baseMul = mul;
            resultAdd = baseMul * resultAdd + add;
            resultMul = baseMul * resultMul;
        }
        add = mul * add + add;
        mul = mul * mul;
        steps >>= 1;
    }
    return resultMul * seed + resultAdd;
}
}

bool RgssArchive::readIndexV1()
{
    quint32 seed = 0xDEADCAFEu;
    const auto next = [&seed]() {
        const quint32 key = seed;
        seed = seed * 7u + 3u;
        return key;
    };

    const qint64 total = mIo.size();
    qint64 pos = 8;
    while(pos + 4 <= total)
    {
        const QByteArray lengthData = mIo.readAt(pos, 4);
        if(lengthData.size() < 4)
            break;
        const quint32 nameLength = rd32(lengthData, 0) ^ next();
        pos += 4;
        if(nameLength == 0 || nameLength > 4096 || pos + nameLength + 4 > total)
            break;

        QByteArray rawName = mIo.readAt(pos, nameLength);
        pos += nameLength;
        for(int i = 0; i < rawName.size(); ++i)
            rawName[i] = char(quint8(rawName[i]) ^ quint8(next()));

        const QByteArray sizeData = mIo.readAt(pos, 4);
        if(sizeData.size() < 4)
            break;
        const quint32 size = rd32(sizeData, 0) ^ next();
        pos += 4;
        if(size == 0 || pos + size > total)
            break;

        Entry entry;
        entry.name = decodeName(rawName);
        entry.size = size;
        entry.dataOffset = pos;
        entry.key = seed;
        entry.compressedSize = size;
        mIndex.insert(entry.name, mEntries.size());
        mEntries.append(entry);
        pos += size;
        // Version 1 encrypts the payload with the same generator, so the
        // index reader has to skip those key steps to stay in sync.
        seed = advanceV1Key(seed, quint64(size));
    }
    return !mEntries.isEmpty();
}

bool RgssArchive::readIndexV3(quint32 key)
{
    const qint64 total = mIo.size();
    qint64 pos = 12;
    while(pos + 16 <= total)
    {
        const QByteArray index = mIo.readAt(pos, 16);
        if(index.size() < 16)
            break;
        const quint32 offset = rd32(index, 0) ^ key;
        if(offset == 0)
            break;
        const quint32 size = rd32(index, 4) ^ key;
        const quint32 entryKey = rd32(index, 8) ^ key;
        const quint32 nameLength = rd32(index, 12) ^ key;
        pos += 16;
        if(nameLength == 0 || nameLength > 4096 || pos + nameLength > total)
            break;

        QByteArray rawName = mIo.readAt(pos, nameLength);
        pos += nameLength;
        for(int i = 0; i < rawName.size(); ++i)
            rawName[i] = char(quint8(rawName[i]) ^ quint8(key >> ((i & 3) * 8)));

        if(size == 0 || qint64(offset) + size > total)
            break;

        Entry entry;
        entry.name = decodeName(rawName);
        entry.size = size;
        entry.dataOffset = offset;
        entry.key = entryKey;
        entry.compressedSize = size;
        mIndex.insert(entry.name, mEntries.size());
        mEntries.append(entry);
    }
    return !mEntries.isEmpty();
}

} // namespace

std::shared_ptr<Archive> openRgssArchive(const QString &path, const QByteArray &memoryData,
                                         QString *error)
{
    return RgssArchive::open(path, memoryData, error);
}

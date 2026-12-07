#include "archive.h"

#include <QDebug>
#include <QHash>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QJsonValue>

namespace {

quint32 rd32(const QByteArray &data, int pos)
{
    return quint32(quint8(data.at(pos)))
         | (quint32(quint8(data.at(pos + 1))) << 8)
         | (quint32(quint8(data.at(pos + 2))) << 16)
         | (quint32(quint8(data.at(pos + 3))) << 24);
}

qint64 jsonInt(const QJsonValue &value)
{
    if(value.isString())
        return value.toString().toLongLong();
    if(value.isDouble())
        return qint64(value.toDouble());
    return -1;
}

// Electron/Chromium asar: 16 byte header followed by a JSON index. Files are
// stored either right after the index (offset is relative to it) or next to the
// archive in a "<archive>.unpacked" directory (that variant is skipped here).
class AsarArchive : public Archive
{
public:
    static std::shared_ptr<AsarArchive> open(const QString &path, const QByteArray &memoryData,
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
        if(entry.dataOffset <= 0 || entry.size <= 0)
            return QByteArray();
        return mIo.readAt(entry.dataOffset, entry.size);
    }

private:
    void parseNode(const QJsonObject &node, const QString &prefix);

    ArchiveIo mIo;
    qint64 mBase = 0;
    QVector<Entry> mEntries;
    QHash<QString, int> mIndex;
};

std::shared_ptr<AsarArchive> AsarArchive::open(const QString &path, const QByteArray &memoryData,
                                               QString *error)
{
    auto archive = std::make_shared<AsarArchive>();
    archive->mIo = ArchiveIo(path, memoryData);
    ArchiveIo &io = archive->mIo;
    if(!io.isOpen() || io.size() < 16)
        return nullptr;

    const QByteArray head = io.readAt(0, 16);
    if(head.size() < 16 || rd32(head, 0) != 4)
        return nullptr;

    // Pickle header: u32 4, u32 header size, then two more u32 fields; the
    // JSON string starts at 16. GARbro derives its length as header_size - 8.
    const qint64 jsonLength = qint64(rd32(head, 4)) - 8;
    const qint64 dataBase = 16 + jsonLength;
    if(jsonLength < 2 || dataBase > io.size())
        return nullptr;

    QByteArray json = io.readAt(16, jsonLength);
    while(json.endsWith('\0'))
        json.chop(1);

    QJsonParseError parseError{};
    const QJsonDocument document = QJsonDocument::fromJson(json, &parseError);
    if(parseError.error != QJsonParseError::NoError || !document.isObject())
    {
        if(error)
            *error = QStringLiteral("invalid asar index: %1").arg(parseError.errorString());
        return nullptr;
    }

    archive->mBase = dataBase;
    const QJsonObject files = document.object().value(QStringLiteral("files")).toObject();
    archive->parseNode(files, QString());
    if(archive->mEntries.isEmpty())
    {
        if(error)
            *error = QStringLiteral("asar archive has no readable entries");
        return nullptr;
    }
    return archive;
}

void AsarArchive::parseNode(const QJsonObject &node, const QString &prefix)
{
    for(auto it = node.begin(); it != node.end(); ++it)
    {
        const QString name = it.key();
        if(name.isEmpty())
            continue;
        const QJsonObject child = it.value().toObject();
        if(child.isEmpty())
            continue;
        const QString fullName = prefix.isEmpty() ? name : prefix + QLatin1Char('/') + name;

        if(child.value(QStringLiteral("files")).isObject())
        {
            parseNode(child.value(QStringLiteral("files")).toObject(), fullName);
            continue;
        }
        // Unpacked files live in "<archive>.unpacked", links are aliases.
        if(child.value(QStringLiteral("unpacked")).toBool())
            continue;
        if(child.value(QStringLiteral("link")).isString())
            continue;

        Entry entry;
        entry.name = fullName;
        entry.size = jsonInt(child.value(QStringLiteral("size")));
        const qint64 offset = jsonInt(child.value(QStringLiteral("offset")));
        if(entry.size <= 0 || offset < 0)
            continue;
        entry.dataOffset = mBase + offset;
        if(entry.dataOffset + entry.size > mIo.size())
            continue;
        entry.compressedSize = entry.size;

        mIndex.insert(entry.name, mEntries.size());
        mEntries.append(entry);
    }
}

} // namespace

std::shared_ptr<Archive> openAsarArchive(const QString &path, const QByteArray &memoryData,
                                         QString *error)
{
    return AsarArchive::open(path, memoryData, error);
}

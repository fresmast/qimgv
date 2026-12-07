#include "archive.h"

#include "ziparchive.h"

#include <QCoreApplication>
#include <QDebug>
#include <QFileInfo>
#include <QHash>
#include <QMutex>
#include <QMutexLocker>
#include <QSet>
#include <QThread>

#include <algorithm>

namespace {

QHash<QString, QString> gPasswords;
QHash<QString, QString> gCancelled; // archives the user declined to unlock
QMutex gPasswordMutex;
std::function<QString(const QString &, const QString &)> gPasswordProvider;

QString passwordKey(const QString &archivePath) {
    const QFileInfo info(archivePath);
    if(info.exists())
        return info.absoluteFilePath();
    return archivePath;
}

// ZipArchive predates the generic Archive interface; this adapter exposes it
// under the common one so VirtualFs only talks to Archive.
class ZipBackend : public Archive {
public:
    ZipBackend(std::shared_ptr<ZipArchive> archive, const QString &path)
        : mArchive(std::move(archive))
        , mPath(path) {
        const QVector<ZipArchive::Entry> &source = mArchive->entries();
        mEntries.reserve(source.size());
        for(const ZipArchive::Entry &entry : source) {
            Entry converted;
            converted.name = entry.name;
            converted.size = entry.size;
            converted.compressedSize = entry.compressedSize;
            converted.crc = entry.crc;
            converted.method = entry.method;
            converted.flags = entry.flags;
            converted.localHeaderOffset = entry.localHeaderOffset;
            converted.mtime = entry.mtime;
            converted.isDir = entry.isDir;
            mEntries.append(converted);
            mIndex.insert(converted.name, mEntries.size() - 1);
            for(int slash = converted.name.indexOf('/'); slash > 0;
                slash = converted.name.indexOf('/', slash + 1))
                mDirs.insert(converted.name.left(slash));
        }
    }

    const QVector<Entry> &entries() const override { return mEntries; }

    bool find(const QString &name, Entry &entry) const override {
        const auto it = mIndex.constFind(name);
        if(it == mIndex.constEnd())
            return false;
        entry = mEntries.at(it.value());
        return true;
    }

    QByteArray readData(const Entry &entry) const override {
        ZipArchive::Entry source;
        if(!mArchive->find(entry.name, source))
            return QByteArray();
        return mArchive->readData(source);
    }

    bool hasDirectory(const QString &name) const override {
        return mDirs.contains(name);
    }

private:
    std::shared_ptr<ZipArchive> mArchive;
    QString mPath;
    QVector<Entry> mEntries;
    QHash<QString, int> mIndex;
    QSet<QString> mDirs;
};

qint64 rd32(const QByteArray &data, int pos) {
    if(pos < 0 || pos + 4 > data.size())
        return -1;
    return quint32(quint8(data.at(pos)))
            | (quint32(quint8(data.at(pos + 1))) << 8)
            | (quint32(quint8(data.at(pos + 2))) << 16)
            | (quint32(quint8(data.at(pos + 3))) << 24);
}

bool looksLikeZip(const QByteArray &head) {
    return head.size() >= 4 && head.at(0) == 'P' && head.at(1) == 'K'
            && (head.at(2) == 3 || head.at(2) == 5);
}

// ASAR starts with three little endian uint32: 4, header size, json size.
bool looksLikeAsar(const QByteArray &head) {
    if(head.size() < 20)
        return false;
    const qint64 first = rd32(head, 0);
    const qint64 headerSize = rd32(head, 4);
    return first == 4 && headerSize > 8 && headerSize < (qint64(1) << 28)
            && head.mid(16, 1) == "{";
}

// DX Library archives used by WOLF RPG Editor start with "DX".
bool looksLikeWolf(const QByteArray &head) {
    return head.size() >= 4 && head.at(0) == 'D' && head.at(1) == 'X';
}

} // namespace

std::shared_ptr<Archive> openZipArchive(const QString &path, const QByteArray &memoryData,
                                       QString *error) {
    std::shared_ptr<ZipArchive> zip = memoryData.isEmpty()
            ? ZipArchive::open(path, error)
            : ZipArchive::openBytes(memoryData, error);
    if(!zip)
        return nullptr;
    return std::make_shared<ZipBackend>(zip, path);
}

ArchiveIo::ArchiveIo(const QString &path, const QByteArray &data)
    : mPath(path)
    , mData(data) {
    if(mData.isEmpty() && !mPath.isEmpty()) {
        mFile.setFileName(mPath);
        if(mFile.open(QIODevice::ReadOnly))
            mSize = mFile.size();
    } else {
        mSize = mData.size();
    }
}

ArchiveIo::ArchiveIo(ArchiveIo &&other) noexcept
    : mPath(std::move(other.mPath))
    , mData(std::move(other.mData))
    , mSize(other.mSize) {
    // QFile cannot be moved, so reopen the file when the source had one.
    other.mSize = -1;
    if(mData.isEmpty() && !mPath.isEmpty()) {
        mFile.setFileName(mPath);
        if(mFile.open(QIODevice::ReadOnly))
            mSize = mFile.size();
        else
            mSize = -1;
    }
}

ArchiveIo &ArchiveIo::operator=(ArchiveIo &&other) noexcept {
    if(this == &other)
        return *this;
    mFile.close();
    mPath = std::move(other.mPath);
    mData = std::move(other.mData);
    mSize = other.mSize;
    other.mSize = -1;
    if(mData.isEmpty() && !mPath.isEmpty()) {
        mFile.setFileName(mPath);
        if(mFile.open(QIODevice::ReadOnly))
            mSize = mFile.size();
        else
            mSize = -1;
    }
    return *this;
}

bool ArchiveIo::isOpen() const {
    if(!mData.isEmpty())
        return true;
    return mFile.isOpen();
}

qint64 ArchiveIo::size() const {
    return mSize;
}

bool ArchiveIo::readAt(qint64 offset, qint64 size, QByteArray &out) const {
    if(offset < 0 || size < 0 || mSize < 0 || offset + size > mSize)
        return false;
    if(!mData.isEmpty()) {
        out = mData.mid(int(offset), int(size));
        return out.size() == size;
    }
    if(!mFile.isOpen())
        return false;
    QMutexLocker locker(&mMutex);
    if(!mFile.seek(offset))
        return false;
    out = mFile.read(size);
    return out.size() == size;
}

QByteArray ArchiveIo::readAt(qint64 offset, qint64 size) const {
    QByteArray data;
    readAt(offset, size, data);
    return data;
}

bool Archive::hasDirectory(const QString &name) const {
    if(name.isEmpty())
        return true;
    const QString prefix = name + QLatin1Char('/');
    for(const Entry &entry : entries()) {
        if(entry.name.startsWith(prefix))
            return true;
    }
    return false;
}

QStringList Archive::suffixes() {
    return QStringList{"zip", "7z", "xp3", "asar", "wolf", "rgss3a", "rgssad", "rgss2a"};
}

bool Archive::supportsSuffix(const QString &suffix) {
    return suffixes().contains(suffix.toLower());
}

void Archive::setPasswordProvider(std::function<QString(const QString &, const QString &)> provider) {
    QMutexLocker locker(&gPasswordMutex);
    gPasswordProvider = std::move(provider);
}

void Archive::cachePassword(const QString &archivePath, const QString &password) {
    QMutexLocker locker(&gPasswordMutex);
    gPasswords.insert(passwordKey(archivePath), password);
    if(!password.isEmpty())
        gCancelled.remove(passwordKey(archivePath));
}

void Archive::clearPasswordCache() {
    QMutexLocker locker(&gPasswordMutex);
    gPasswords.clear();
    gCancelled.clear();
}

void Archive::forgetPassword(const QString &archivePath) {
    QMutexLocker locker(&gPasswordMutex);
    const QString key = passwordKey(archivePath);
    gPasswords.remove(key);
    gCancelled.remove(key);
}

QString Archive::cachedPassword(const QString &archivePath) {
    QMutexLocker locker(&gPasswordMutex);
    return gPasswords.value(passwordKey(archivePath));
}

QString Archive::requestPassword(const QString &archivePath, const QString &hint) {
    const QString key = passwordKey(archivePath);

    {
        QMutexLocker locker(&gPasswordMutex);
        const auto it = gPasswords.constFind(key);
        if(it != gPasswords.constEnd() && !it.value().isEmpty())
            return it.value();
        if(gCancelled.contains(key))
            return QString();
    }

    std::function<QString(const QString &, const QString &)> provider;
    {
        QMutexLocker locker(&gPasswordMutex);
        provider = gPasswordProvider;
    }
    if(!provider)
        return QString();

    // The dialog must run on the GUI thread even when a thumbnail worker
    // triggered the archive open.
    QString password;
    if(QCoreApplication::instance() && QThread::currentThread() != QCoreApplication::instance()->thread()) {
        QMetaObject::invokeMethod(QCoreApplication::instance(), [&]() {
            password = provider(archivePath, hint);
        }, Qt::BlockingQueuedConnection);
    } else {
        password = provider(archivePath, hint);
    }

    QMutexLocker locker(&gPasswordMutex);
    if(password.isEmpty()) {
        gCancelled.insert(key, QString());
        return QString();
    }
    gPasswords.insert(key, password);
    return password;
}

std::shared_ptr<Archive> Archive::openBytes(const QByteArray &data, QString *error) {
    if(data.isEmpty()) {
        if(error)
            *error = QStringLiteral("empty archive data");
        return nullptr;
    }
    const QByteArray head = data.left(64);
    if(looksLikeZip(data))
        return openZipArchive(QString(), data, error);
    if(head.startsWith("7z\xBC\xAF'\x1C"))
        return open7zArchive(QString(), data, error);
    if(head.startsWith("XP3\r\n"))
        return openXp3Archive(QString(), data, error);
    if(head.startsWith("RGSSAD"))
        return openRgssArchive(QString(), data, error);
    if(head.startsWith("Fux2Pack"))
        return openRgssArchive(QString(), data, error);
    if(looksLikeAsar(head))
        return openAsarArchive(QString(), data, error);
    if(looksLikeWolf(head))
        return openWolfArchive(QString(), data, error);
    return nullptr;
}

std::shared_ptr<Archive> Archive::open(const QString &path, QString *error) {
    const QFileInfo info(path);
    if(!info.exists() || !info.isFile()) {
        if(error)
            *error = QStringLiteral("no such file");
        return nullptr;
    }

    ArchiveIo io(path, QByteArray());
    if(!io.isOpen()) {
        if(error)
            *error = QStringLiteral("cannot open file");
        return nullptr;
    }
    const QByteArray head = io.readAt(0, 64);

    if(looksLikeZip(head))
        return openZipArchive(path, QByteArray(), error);
    if(head.startsWith("7z\xBC\xAF'\x1C"))
        return open7zArchive(path, QByteArray(), error);
    if(head.startsWith("XP3\r\n"))
        return openXp3Archive(path, QByteArray(), error);
    if(head.startsWith("RGSSAD"))
        return openRgssArchive(path, QByteArray(), error);
    if(head.startsWith("Fux2Pack"))
        return openRgssArchive(path, QByteArray(), error);
    if(looksLikeAsar(head))
        return openAsarArchive(path, QByteArray(), error);
    if(looksLikeWolf(head))
        return openWolfArchive(path, QByteArray(), error);

    // Unknown magic: let the suffix pick the backend so mislabelled archives
    // still open.
    const QString suffix = info.suffix().toLower();
    if(suffix == QLatin1String("asar"))
        return openAsarArchive(path, QByteArray(), error);
    if(suffix == QLatin1String("wolf"))
        return openWolfArchive(path, QByteArray(), error);
    if(suffix == QLatin1String("xp3"))
        return openXp3Archive(path, QByteArray(), error);
    if(suffix.startsWith(QLatin1String("rgss")))
        return openRgssArchive(path, QByteArray(), error);
    if(suffix == QLatin1String("7z"))
        return open7zArchive(path, QByteArray(), error);
    if(suffix == QLatin1String("zip"))
        return openZipArchive(path, QByteArray(), error);

    if(error)
        *error = QStringLiteral("unrecognised archive format");
    return nullptr;
}

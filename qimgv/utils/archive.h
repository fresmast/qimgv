#ifndef ARCHIVE_H
#define ARCHIVE_H

#include <QByteArray>
#include <QDateTime>
#include <QFile>
#include <QMutex>
#include <QString>
#include <QStringList>
#include <QVector>

#include <functional>
#include <memory>

// Read-only access to the contents of an archive file. Backends (zip, 7z,
// xp3, asar, wolf, rgss) implement this interface and are created through the
// sniffing factory below, so callers never need to know the container type.
class Archive {
public:
    struct Entry {
        QString name;
        qint64 size = 0;
        qint64 compressedSize = 0;
        quint32 crc = 0;
        quint16 method = 0;
        quint16 flags = 0;
        quint32 localHeaderOffset = 0;
        // Offset of the payload inside the archive file, used by backends that
        // do not have a zip-style local header (7z, xp3, asar, rgss, wolf).
        qint64 dataOffset = 0;
        // Per-entry decryption key (rgss archives).
        quint32 key = 0;
        QDateTime mtime;
        bool isDir = false;
    };

    virtual ~Archive() = default;

    virtual const QVector<Entry> &entries() const = 0;
    virtual bool find(const QString &name, Entry &entry) const = 0;
    virtual QByteArray readData(const Entry &entry) const = 0;

    // True when \a name is an implicit directory, i.e. some entry lives below
    // it. Archives rarely store directory entries.
    virtual bool hasDirectory(const QString &name) const;

    // True when the archive contents (or header) are encrypted. Such archives
    // can only be opened after the user supplied a password.
    virtual bool isEncrypted() const { return false; }

    // Opens the archive at a path. Archive encryption is handled by asking the
    // password provider installed by the UI.
    static std::shared_ptr<Archive> open(const QString &path, QString *error = nullptr);

    // Opens an archive that is itself stored inside another archive.
    static std::shared_ptr<Archive> openBytes(const QByteArray &data, QString *error = nullptr);

    // Suffixes of the supported archive formats, lower case, no dot.
    static QStringList suffixes();
    static bool supportsSuffix(const QString &suffix);

    // The UI installs a provider that asks the user for a password. It may be
    // called from worker threads, in which case the implementation marshals the
    // question to the GUI thread.
    static void setPasswordProvider(std::function<QString(const QString &archivePath, const QString &hint)> provider);

    // Asks the provider (once per archive and session) for a password.
    // Returns an empty string when the user cancelled or no provider is set.
    static QString requestPassword(const QString &archivePath, const QString &hint);

    // Cached password for a archivePath, empty when unknown/cancelled.
    static QString cachedPassword(const QString &archivePath);
    static void cachePassword(const QString &archivePath, const QString &password);
    // Drops a cached (wrong) password so the next requestPassword call asks
    // the user again. Used to retry encrypted archives.
    static void forgetPassword(const QString &archivePath);
    static void clearPasswordCache();

protected:
    // Guards multi step reads (index lookup followed by a payload read) against
    // concurrent readers. Backends share a single file handle per archive, so a
    // thumbnail worker and the GUI could otherwise interleave their seeks.
    mutable QMutex mReadMutex;
};

// Random access to an archive's raw bytes, either from a file on disk or from
// memory (nested archives).
class ArchiveIo {
public:
    ArchiveIo() = default;
    ArchiveIo(const QString &path, const QByteArray &data);
    ArchiveIo(ArchiveIo &&other) noexcept;
    ArchiveIo &operator=(ArchiveIo &&other) noexcept;
    ArchiveIo(const ArchiveIo &) = delete;
    ArchiveIo &operator=(const ArchiveIo &) = delete;

    bool isOpen() const;
    qint64 size() const;
    QByteArray readAt(qint64 offset, qint64 size) const;
    bool readAt(qint64 offset, qint64 size, QByteArray &out) const;

private:
    QString mPath;
    QByteArray mData;
    mutable QFile mFile;
    mutable QMutex mMutex;
    qint64 mSize = -1;
};

// Registered by archive.cpp: creates a backend for the given data. Backends
// are tried in order and return nullptr when the data is not theirs.
std::shared_ptr<Archive> openZipArchive(const QString &path, const QByteArray &memoryData,
                                        QString *error);
std::shared_ptr<Archive> open7zArchive(const QString &path, const QByteArray &memoryData,
                                       QString *error);
std::shared_ptr<Archive> openXp3Archive(const QString &path, const QByteArray &memoryData,
                                        QString *error);
std::shared_ptr<Archive> openAsarArchive(const QString &path, const QByteArray &memoryData,
                                         QString *error);
std::shared_ptr<Archive> openWolfArchive(const QString &path, const QByteArray &memoryData,
                                         QString *error);
std::shared_ptr<Archive> openRgssArchive(const QString &path, const QByteArray &memoryData,
                                         QString *error);

#endif // ARCHIVE_H

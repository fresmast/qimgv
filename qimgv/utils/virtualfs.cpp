#include "virtualfs.h"
#include "archive.h"
#include "settings.h"

#include <QCryptographicHash>
#include <QDebug>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QMutex>
#include <QMutexLocker>
#include <QSet>

namespace {

// Opened archives are cached by path and invalidated when the file on disk
// changes. Thumbnail threads and the browsed directory both hit this.
struct CacheItem {
    std::shared_ptr<Archive> archive;
    qint64 mtime = 0;
    qint64 size = 0;
};

QHash<QString, CacheItem> gCache;
QMutex gCacheMutex;

// Paths can arrive with native (backslash) separators from the command line,
// the shell or file associations. Everything inside VirtualFs works with '/'.
QString norm(const QString &path) {
    if(!path.contains('\\'))
        return path;
    QString out = path;
    out.replace('\\', '/');
    return out;
}

void trimSlashes(QString &path) {
    while(path.endsWith('/'))
        path.chop(1);
    while(path.startsWith('/'))
        path.remove(0, 1);
}

// The real file at the bottom of a nesting chain: "a.zip!b.zip!c.zip" -> "a.zip".
QString outermostRealFile(const QString &archivePath) {
    const QString p = norm(archivePath);
    int pos = p.indexOf('!');
    while(pos > 0) {
        const QString candidate = p.left(pos);
        if(VirtualFs::isArchivePath(candidate) && QFileInfo(candidate).isFile())
            return candidate;
        pos = p.indexOf('!', pos + 1);
    }
    return p;
}

std::shared_ptr<Archive> openArchive(const QString &archivePath);

// True when \a inner names an entry or an implicit directory in \a archive.
bool entryResolves(const std::shared_ptr<Archive> &archive, const QString &inner) {
    if(inner.isEmpty())
        return true;
    Archive::Entry entry;
    if(archive->find(inner, entry))
        return true;
    return archive->hasDirectory(inner);
}

// Descends into archives stored inside \a archive: "inner.zip!img/a.png".
bool descend(const std::shared_ptr<Archive> &archive, const QString &rest,
             std::shared_ptr<Archive> &outArchive, QString &outInner, int depth) {
    if(depth > 3)
        return false;
    int pos = rest.indexOf('!');
    while(pos > 0) {
        const QString candidate = rest.left(pos);
        if(VirtualFs::isArchivePath(candidate)) {
            Archive::Entry entry;
            if(archive->find(candidate, entry) && !entry.isDir) {
                const QByteArray data = archive->readData(entry);
                if(!data.isEmpty()) {
                    QString error;
                    std::shared_ptr<Archive> nested = Archive::openBytes(data, &error);
                    if(nested) {
                        QString remaining = rest.mid(pos + 1);
                        trimSlashes(remaining);
                        if(remaining.isEmpty()) {
                            outArchive = nested;
                            outInner.clear();
                            return true;
                        }
                        if(entryResolves(nested, remaining)) {
                            outArchive = nested;
                            outInner = remaining;
                            return true;
                        }
                        if(descend(nested, remaining, outArchive, outInner, depth + 1))
                            return true;
                    }
                }
            }
        }
        pos = rest.indexOf('!', pos + 1);
    }
    return false;
}

// Resolves a path to the archive that actually stores it and the entry name
// inside that archive. Handles "! " in real file names, entry names that start
// with '!' and archives nested inside archives.
bool resolveVirtual(const QString &path, std::shared_ptr<Archive> &archive, QString &inner) {
    const QString p = norm(path);
    int pos = p.indexOf('!');
    while(pos > 0) {
        const QString candidate = p.left(pos);
        if(VirtualFs::isArchivePath(candidate)) {
            std::shared_ptr<Archive> found = openArchive(candidate);
            if(found) {
                QString rest = p.mid(pos + 1);
                trimSlashes(rest);
                if(rest.isEmpty() || entryResolves(found, rest)) {
                    archive = found;
                    inner = rest;
                    return true;
                }
                std::shared_ptr<Archive> nested;
                QString nestedInner;
                if(descend(found, rest, nested, nestedInner, 0)) {
                    archive = nested;
                    inner = nestedInner;
                    return true;
                }
            }
        }
        pos = p.indexOf('!', pos + 1);
    }
    return false;
}

std::shared_ptr<Archive> openArchive(const QString &archivePath) {
    const QString realFile = outermostRealFile(archivePath);
    const QFileInfo info(realFile);
    if(!info.exists() || !info.isFile())
        return nullptr;

    const qint64 mtime = info.lastModified().toMSecsSinceEpoch();
    const qint64 size = info.size();

    {
        QMutexLocker locker(&gCacheMutex);
        const auto it = gCache.constFind(archivePath);
        if(it != gCache.constEnd() && it->mtime == mtime && it->size == size)
            return it->archive;
    }

    if(archivePath.count(QLatin1Char('!')) > 4) {
        qDebug() << "VirtualFs: archive nesting too deep:" << archivePath;
        return nullptr;
    }

    QString error;
    std::shared_ptr<Archive> archive;
    std::shared_ptr<Archive> parent;
    QString inner;
    if(resolveVirtual(archivePath, parent, inner) && !inner.isEmpty()) {
        // An archive stored inside another archive: unpack the inner one into
        // memory and index it from there.
        Archive::Entry entry;
        if(parent->find(inner, entry) && !entry.isDir) {
            const QByteArray data = parent->readData(entry);
            if(!data.isEmpty())
                archive = Archive::openBytes(data, &error);
        }
    } else {
        archive = Archive::open(archivePath, &error);
    }

    if(!archive) {
        qDebug() << "VirtualFs: cannot open" << archivePath << ":" << error;
        QMutexLocker locker(&gCacheMutex);
        gCache.remove(archivePath);
        return nullptr;
    }

    QMutexLocker locker(&gCacheMutex);
    gCache.insert(archivePath, CacheItem{archive, mtime, size});
    return archive;
}

} // namespace

namespace VirtualFs {

QStringList archiveSuffixes() {
    return Archive::suffixes();
}

bool isArchivePath(const QString &path) {
    const QString p = norm(path);
    const int dot = p.lastIndexOf('.');
    if(dot < 0)
        return false;
    // Only '/' matters here: a real file name may contain '!', and a nested
    // archive name is still an archive name.
    if(dot < p.lastIndexOf('/'))
        return false;
    return Archive::supportsSuffix(p.mid(dot + 1));
}

bool isArchiveFile(const QString &path) {
    if(isVirtual(path))
        return false;
    return isArchivePath(path) && QFileInfo(norm(path)).isFile();
}

bool isVirtual(const QString &path) {
    std::shared_ptr<Archive> archive;
    QString inner;
    return resolveVirtual(path, archive, inner);
}

bool split(const QString &path, QString &archivePath, QString &innerPath) {
    const QString p = norm(path);
    int pos = p.indexOf('!');
    while(pos > 0) {
        const QString candidate = p.left(pos);
        if(isArchivePath(candidate)) {
            std::shared_ptr<Archive> archive = openArchive(candidate);
            if(archive) {
                QString rest = p.mid(pos + 1);
                trimSlashes(rest);
                if(rest.isEmpty() || entryResolves(archive, rest)) {
                    archivePath = candidate;
                    innerPath = rest;
                    return true;
                }
                std::shared_ptr<Archive> nested;
                QString nestedInner;
                if(descend(archive, rest, nested, nestedInner, 0)) {
                    archivePath = candidate;
                    innerPath = rest;
                    return true;
                }
            }
        }
        pos = p.indexOf('!', pos + 1);
    }
    return false;
}

QString join(const QString &archivePath, const QString &innerPath) {
    QString inner = norm(innerPath);
    while(inner.startsWith('/'))
        inner.remove(0, 1);
    if(inner.isEmpty())
        return norm(archivePath) + QLatin1Char('!');
    return norm(archivePath) + QLatin1Char('!') + inner;
}

QString fileName(const QString &path) {
    const QString p = norm(path);
    std::shared_ptr<Archive> archive;
    QString inner;
    if(resolveVirtual(p, archive, inner)) {
        // The path string ends with '!' + inner, so the archive part is known.
        const QString archivePart = inner.isEmpty()
                ? p.left(int(p.size()) - 1)
                : p.left(int(p.size()) - inner.size() - 1);
        if(inner.isEmpty())
            return QFileInfo(archivePart).fileName();
        return inner.mid(inner.lastIndexOf('/') + 1);
    }
    return p.mid(p.lastIndexOf('/') + 1);
}

QString suffix(const QString &path) {
    const QString name = fileName(path);
    const int dot = name.lastIndexOf('.');
    if(dot <= 0)
        return QString();
    return name.mid(dot + 1).toLower();
}

QString parentPath(const QString &path) {
    const QString p = norm(path);
    std::shared_ptr<Archive> archive;
    QString inner;
    if(resolveVirtual(p, archive, inner)) {
        const QString archivePart = inner.isEmpty()
                ? p.left(int(p.size()) - 1)
                : p.left(int(p.size()) - inner.size() - 1);
        if(inner.isEmpty()) {
            // leaving an archive root, either to its parent archive or to the
            // real directory that holds the archive file
            if(isVirtual(archivePart))
                return parentPath(archivePart);
            return QFileInfo(archivePart).absolutePath();
        }
        const int slash = inner.lastIndexOf('/');
        const QString dir = slash < 0 ? QString() : inner.left(slash);
        return join(archivePart, dir);
    }

    QString trimmed = p;
    while(trimmed.size() > 1 && trimmed.endsWith('/'))
        trimmed.chop(1);
    const int slash = trimmed.lastIndexOf('/');
    if(slash < 0)
        return QString();
#ifdef _WIN32
    // "/C:/dir" style roots are not valid, keep the drive letter path
    if(slash == 2 && trimmed.at(1) == ':')
        return trimmed.left(3);
#endif
    return trimmed.left(slash);
}

QString realPath(const QString &path) {
    // Walk out of every nesting level: "a.zip!b.zip!c.png" -> "a.zip".
    QString current = norm(path);
    for(;;) {
        QString archivePath;
        QString innerPath;
        if(!split(current, archivePath, innerPath))
            return current;
        current = archivePath;
    }
}

QString realDirectory(const QString &path) {
    return QFileInfo(realPath(path)).absolutePath();
}

QDateTime lastModified(const QString &path) {
    const QString p = norm(path);
    std::shared_ptr<Archive> archive;
    QString inner;
    if(resolveVirtual(p, archive, inner)) {
        Entry entry;
        if(inner.isEmpty() || !stat(p, entry) || !entry.mtime.isValid())
            return QFileInfo(realPath(p)).lastModified();
        return entry.mtime;
    }
    return QFileInfo(p).lastModified();
}

bool exists(const QString &path) {
    Entry entry;
    return stat(path, entry);
}

bool isDirectory(const QString &path) {
    Entry entry;
    return stat(path, entry) && entry.isDir;
}

bool stat(const QString &path, Entry &entry) {
    const QString p = norm(path);
    std::shared_ptr<Archive> archive;
    QString inner;
    if(resolveVirtual(p, archive, inner)) {
        const QString archivePart = inner.isEmpty()
                ? p.left(int(p.size()) - 1)
                : p.left(int(p.size()) - inner.size() - 1);
        const QFileInfo archiveInfo(archivePart);
        const QDateTime archiveMtime = archiveInfo.isFile()
                ? archiveInfo.lastModified()
                : QFileInfo(realPath(archivePart)).lastModified();

        entry = Entry();
        entry.path = p;
        entry.name = fileName(p);
        entry.mtime = archiveMtime;

        if(inner.isEmpty()) {
            // the archive itself behaves like a directory
            entry.isDir = true;
            return true;
        }

        Archive::Entry archiveEntry;
        if(archive->find(inner, archiveEntry)) {
            entry.size = archiveEntry.size;
            if(archiveEntry.mtime.isValid())
                entry.mtime = archiveEntry.mtime;
            entry.isDir = archiveEntry.isDir;
            // an archive stored inside the archive is browsable as a folder
            if(!entry.isDir && isArchivePath(inner))
                entry.isDir = true;
            return true;
        }

        // directories are often not stored as explicit entries
        if(archive->hasDirectory(inner)) {
            entry.isDir = true;
            return true;
        }

        return false;
    }

    const QFileInfo info(p);
    if(!info.exists())
        return false;

    entry = Entry();
    entry.name = info.fileName();
    entry.path = p;
    entry.size = info.size();
    entry.mtime = info.lastModified();
    entry.isDir = info.isDir();
    return true;
}

QByteArray readAll(const QString &path) {
    const QString p = norm(path);
    std::shared_ptr<Archive> archive;
    QString inner;
    if(resolveVirtual(p, archive, inner)) {
        if(inner.isEmpty())
            return QByteArray();
        Archive::Entry entry;
        if(!archive->find(inner, entry) || entry.isDir)
            return QByteArray();
        return archive->readData(entry);
    }

    QFile file(p);
    if(!file.open(QIODevice::ReadOnly))
        return QByteArray();
    return file.readAll();
}

namespace {

// Directory that holds the extracted archive entries (videos and anything else
// that has to exist as a real file). Kept small: only a handful of files.
QString materializeDir() {
    QString base = settings ? settings->tmpDir() : QString();
    if(base.isEmpty())
        base = QDir::tempPath() + "/";
    base += "media";
    QDir dir(base);
    if(!dir.exists())
        dir.mkpath(".");
    return dir.absolutePath();
}

// Removes the oldest extracts; keeps the last few so going back and forth
// between neighbouring videos does not re-extract them every time.
void trimMaterializedDir(const QString &dirPath) {
    QDir dir(dirPath);
    const QFileInfoList files = dir.entryInfoList(QStringList() << QStringLiteral("*"),
                                                  QDir::Files,
                                                  QDir::Time | QDir::Reversed);
    const int keep = 8;
    const QDateTime expire = QDateTime::currentDateTime().addSecs(-24 * 3600);
    int kept = 0;
    for(const QFileInfo &file : files) {
        // an extract that is being written right now must not be touched
        if(file.suffix().compare(QLatin1String("part"), Qt::CaseInsensitive) == 0)
            continue;
        const bool overLimit = kept >= keep;
        const bool expired = file.lastModified() < expire;
        if((overLimit || expired) && QFile::remove(file.absoluteFilePath()))
            continue;
        ++kept;
    }
}

} // namespace

QString materialize(const QString &path, QString *error) {
    const QString p = norm(path);
    if(!isVirtual(p))
        return p;

    Entry entry;
    if(!stat(p, entry) || entry.isDir) {
        if(error)
            *error = QStringLiteral("not a file");
        return QString();
    }

    const QString dirPath = materializeDir();
    // stable name: same archive entry -> same file
    const QString key = QString("%1|%2|%3").arg(p).arg(entry.size).arg(entry.mtime.toMSecsSinceEpoch());
    const QString hash = QString(QCryptographicHash::hash(key.toUtf8(), QCryptographicHash::Md5).toHex());
    const QString suffixString = suffix(p);
    const QString filePath = dirPath + "/" + hash
            + (suffixString.isEmpty() ? QString() : "." + suffixString);

    if(QFileInfo(filePath).isFile()) {
        // reuse the existing extract and mark it as recently used for the
        // trim above ("ReadWrite" only to be allowed to set the timestamp)
        QFile extracted(filePath);
        if(extracted.open(QIODevice::ReadWrite)) {
            extracted.setFileTime(QDateTime::currentDateTime(), QFileDevice::FileModificationTime);
            extracted.close();
            return filePath;
        } else if(extracted.open(QIODevice::ReadOnly)) {
            extracted.close();
            return filePath;
        }
    }

    const QByteArray data = readAll(p);
    if(data.isEmpty()) {
        if(error)
            *error = QStringLiteral("cannot extract entry");
        return QString();
    }

    const QString partPath = filePath + ".part";
    QFile::remove(partPath);
    QFile file(partPath);
    if(!file.open(QIODevice::WriteOnly)) {
        if(error)
            *error = file.errorString();
        return QString();
    }
    const bool written = file.write(data) == data.size();
    file.close();
    if(!written) {
        QFile::remove(partPath);
        if(error)
            *error = QStringLiteral("cannot write temporary file");
        return QString();
    }
    QFile::remove(filePath);
    if(!QFile::rename(partPath, filePath)) {
        QFile::remove(partPath);
        if(error)
            *error = QStringLiteral("cannot rename temporary file");
        return QString();
    }

    trimMaterializedDir(dirPath);
    return filePath;
}

QByteArray readHead(const QString &path, int maxBytes) {
    const QString p = norm(path);
    std::shared_ptr<Archive> archive;
    QString inner;
    if(resolveVirtual(p, archive, inner)) {
        const QByteArray data = readAll(p);
        if(data.isEmpty())
            return data;
        return data.left(maxBytes);
    }

    QFile file(p);
    if(!file.open(QIODevice::ReadOnly))
        return QByteArray();
    return file.read(maxBytes);
}

bool listDir(const QString &dirPath, std::vector<Entry> &out, bool recursive) {
    const QString p = norm(dirPath);
    std::shared_ptr<Archive> archive;
    QString inner;
    if(!resolveVirtual(p, archive, inner))
        return false;

    if(!inner.isEmpty()) {
        Archive::Entry self;
        if(archive->find(inner, self)) {
            if(!self.isDir) {
                // A nested archive is browsable as another directory.
                if(!isArchivePath(inner))
                    return false;
                const QByteArray data = archive->readData(self);
                if(data.isEmpty())
                    return false;
                QString error;
                std::shared_ptr<Archive> nested = Archive::openBytes(data, &error);
                if(!nested) {
                    qDebug() << "VirtualFs: cannot open nested archive" << p << ":" << error;
                    return false;
                }
                archive = nested;
                inner.clear();
            }
        } else if(!archive->hasDirectory(inner)) {
            return false;
        }
    }

    const QString archivePart = inner.isEmpty()
            ? p.left(int(p.size()) - 1)
            : p.left(int(p.size()) - inner.size() - 1);
    const QFileInfo archiveInfo(archivePart);
    const QDateTime archiveMtime = archiveInfo.isFile()
            ? archiveInfo.lastModified()
            : QFileInfo(realPath(archivePart)).lastModified();
    const QString prefix = inner.isEmpty() ? QString() : inner + QLatin1Char('/');

    QSet<QString> knownDirs;
    auto appendDir = [&](const QString &name) {
        if(knownDirs.contains(name))
            return;
        knownDirs.insert(name);
        Entry entry;
        entry.name = name;
        entry.path = join(archivePart, inner.isEmpty() ? name : inner + QLatin1Char('/') + name);
        entry.isDir = true;
        entry.mtime = archiveMtime;
        out.push_back(entry);
    };

    for(const Archive::Entry &archiveEntry : archive->entries()) {
        if(!prefix.isEmpty() && !archiveEntry.name.startsWith(prefix))
            continue;

        const QString relative = archiveEntry.name.mid(prefix.size());
        if(relative.isEmpty())
            continue;

        if(archiveEntry.isDir) {
            if(!recursive) {
                // explicit folder entries can be nested ("a/b/"): the list only
                // shows the first level
                const int slash = relative.indexOf('/');
                appendDir(slash >= 0 ? relative.left(slash) : relative);
            }
            continue;
        }

        const int slash = relative.indexOf('/');
        if(slash >= 0 && !recursive) {
            appendDir(relative.left(slash));
            continue;
        }

        // an archive stored inside the archive is browsable as another folder
        const bool nestedArchive = isArchivePath(relative)
                && dirPath.count(QLatin1Char('!')) < 4;

        Entry entry;
        // Recursive listings mirror a real recursive scan: display name only,
        // full relative path in path.
        entry.name = slash >= 0 ? relative.mid(slash + 1) : relative;
        entry.path = join(archivePart, archiveEntry.name);
        entry.size = archiveEntry.size;
        entry.mtime = archiveEntry.mtime.isValid() ? archiveEntry.mtime : archiveMtime;
        entry.isDir = nestedArchive;
        out.push_back(entry);
    }

    return true;
}

} // namespace VirtualFs

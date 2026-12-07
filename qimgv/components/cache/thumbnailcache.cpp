#include "thumbnailcache.h"

#include <QDateTime>
#include <QFile>
#include <QFileInfo>
#include <QFileInfoList>
#include <QRunnable>
#include <QThreadPool>

namespace {

// Runs the (possibly slow) directory scan away from the GUI thread.
class CleanupTask : public QRunnable {
public:
    void run() override {
        ThumbnailCache::cleanup();
    }
};

} // namespace

namespace {
// cleanup() runs on the global thread pool, it must not read settings.
QMutex gCacheInfoMutex;
QString gCacheDirPath;
int gCacheLimitMB = 0;
} // namespace

ThumbnailCache::ThumbnailCache() {
    cacheDirPath = settings->thumbnailCacheDir();
    QMutexLocker locker(&gCacheInfoMutex);
    gCacheDirPath = cacheDirPath;
    gCacheLimitMB = settings->thumbnailCacheLimitMB();
}

QString ThumbnailCache::thumbnailPath(QString id) {
    return QString(cacheDirPath + id + ".png");
}

bool ThumbnailCache::exists(QString id) {
    QString filePath = thumbnailPath(id);
    QFileInfo file(filePath);
    return file.exists() && file.isReadable();
}

void ThumbnailCache::saveThumbnail(QImage *image, QString id) {
    if(!image)
        return;
    const QString filePath = thumbnailPath(id);
    if(!image->save(filePath, "PNG", 15))
        return;

    // Keep an eye on the cache size, but do not scan the directory on every
    // single write: a check every 8 MB (or 120 thumbnails) is plenty.
    bool runCleanup = false;
    {
        QMutexLocker locker(&mutex);
        writtenSinceCheck += QFileInfo(filePath).size();
        ++writesSinceCheck;
        if(writtenSinceCheck >= 8 * 1024 * 1024 || writesSinceCheck >= 120) {
            writtenSinceCheck = 0;
            writesSinceCheck = 0;
            runCleanup = true;
        }
    }
    if(runCleanup)
        cleanup();
}

QImage *ThumbnailCache::readThumbnail(QString id) {
    QString filePath = thumbnailPath(id);
    QFileInfo file(filePath);
    if(file.exists() && file.isReadable()) {
        QImage *thumb = new QImage();
        if(thumb->load(filePath)) {
            // Refresh the timestamp now and then so the LRU cleanup keeps
            // thumbnails of folders that are actually being browsed. Doing it
            // on every read would add a write per thumbnail.
            if(file.lastModified().secsTo(QDateTime::currentDateTime()) > 3600) {
                QFile f(filePath);
                if(f.open(QIODevice::ReadWrite))
                    f.setFileTime(QDateTime::currentDateTime(), QFileDevice::FileModificationTime);
            }
            return thumb;
        } else {
            delete thumb;
            return nullptr;
        }
    } else {
        return nullptr;
    }
}

void ThumbnailCache::cleanup() {
    static QMutex cleanupMutex;
    if(!cleanupMutex.tryLock())
        return; // another thread is already doing this

    QString cacheDir;
    int limitMB = 0;
    {
        QMutexLocker locker(&gCacheInfoMutex);
        cacheDir = gCacheDirPath;
        limitMB = gCacheLimitMB;
    }
    if(limitMB > 0 && !cacheDir.isEmpty()) {
        QDir dir(cacheDir);
        // oldest first: QDir::Time is newest first, Reversed flips it
        const QFileInfoList files = dir.entryInfoList(QStringList() << QStringLiteral("*.png"),
                                                      QDir::Files,
                                                      QDir::Time | QDir::Reversed);
        qint64 total = 0;
        for(const QFileInfo &file : files)
            total += file.size();

        const qint64 limit = qint64(limitMB) * 1024 * 1024;
        if(total > limit) {
            // leave some headroom so the next writes do not trigger a scan right
            // away (and so deleted bytes are not immediately re-written)
            const qint64 target = (limit / 10) * 8;
            qint64 freed = 0;
            int removed = 0;
            for(const QFileInfo &file : files) {
                if(total - freed <= target)
                    break;
                // a thumbnail in use can be locked on windows: just skip it
                if(!QFile::remove(file.absoluteFilePath()))
                    continue;
                freed += file.size();
                ++removed;
            }
            if(removed > 0)
                qDebug() << "[ThumbnailCache] trimmed" << removed << "thumbnails,"
                         << (freed / 1024) << "KB freed," << ((total - freed) / 1024) << "KB left";
        }
    }
    cleanupMutex.unlock();
}

void ThumbnailCache::requestCleanup() {
    QThreadPool::globalInstance()->start(new CleanupTask());
}

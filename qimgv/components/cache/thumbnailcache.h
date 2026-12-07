#pragma once

#include <QObject>
#include <QDir>
#include <QMutex>
#include <QDebug>
#include "settings.h"
#include "sourcecontainers/thumbnail.h"

class ThumbnailCache : public QObject
{
    Q_OBJECT
public:
    explicit ThumbnailCache();

    void saveThumbnail(QImage *image, QString id);
    QImage* readThumbnail(QString id);
    QString thumbnailPath(QString id);
    bool exists(QString id);

    // Deletes the least recently used thumbnails until the directory fits into
    // Settings::thumbnailCacheLimitMB(). No-op when the limit is 0 (unlimited)
    // or when another thread is already cleaning up. Thread safe.
    static void cleanup();
    // cleanup() on the global thread pool: used at startup and after the
    // setting changed, so the UI never blocks on a big cache directory.
    static void requestCleanup();

private:
    // we are still bottlenecked by disk access anyway
    QMutex mutex;
    QString cacheDirPath;
    // writes since the last "should we clean up?" check
    qint64 writtenSinceCheck = 0;
    int writesSinceCheck = 0;
};

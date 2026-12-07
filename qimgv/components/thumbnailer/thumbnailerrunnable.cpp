#include "thumbnailerrunnable.h"
#include "utils/encryptedimage.h"
#include "utils/imagedecoders.h"
#include "utils/virtualfs.h"

#include <QBuffer>

ThumbnailerRunnable::ThumbnailerRunnable(ThumbnailCache* _cache, QString _path, int _size, bool _crop, bool _force) :
    path(_path),
    size(_size),
    crop(_crop),
    force(_force),
    cache(_cache)
{
}

void ThumbnailerRunnable::run() {
    emit taskStart(path, size);
    std::shared_ptr<Thumbnail> thumbnail = generate(cache, path, size, crop, force);
    emit taskEnd(thumbnail, path);
}

QString ThumbnailerRunnable::generateIdString(QString path, int size, bool crop) {
    QString queryStr = path + QString::number(size);
    if(crop)
        queryStr.append("s");
    queryStr = QString("%1").arg(QString(QCryptographicHash::hash(queryStr.toUtf8(),QCryptographicHash::Md5).toHex()));
    return queryStr;
}

std::shared_ptr<Thumbnail> ThumbnailerRunnable::generate(ThumbnailCache* cache, QString path, int size, bool crop, bool force) {
    DocumentInfo imgInfo(path);
    QString thumbnailId = generateIdString(path, size, crop);
    std::unique_ptr<QImage> image;

    QString time = QString::number(imgInfo.lastModified().toMSecsSinceEpoch());

    if(!force && cache) {
        image.reset(cache->readThumbnail(thumbnailId));
        if(image && image->text("lastModified") != time)
            image.reset(nullptr);
    }

    if(!image) {
        if(imgInfo.type() == DocumentType::NONE) {
            std::shared_ptr<Thumbnail> thumbnail(new Thumbnail(imgInfo.fileName(), "", size, nullptr));
            return thumbnail;
        }
        std::pair<QImage*, QSize> pair;
        if(imgInfo.type() == VIDEO)
            pair = createVideoThumbnail(path, size, crop);
        else
            pair = createThumbnail(imgInfo.filePath(), imgInfo.format().toStdString().c_str(), size, crop);
        image.reset(pair.first);
        QSize originalSize = pair.second;

        if(!image || image->isNull())
            return std::shared_ptr<Thumbnail>(new Thumbnail(imgInfo.fileName(), "", size, nullptr));

        image = ImageLib::exifRotated(std::move(image), imgInfo.exifOrientation());

        // put in image info
        image->setText("originalWidth", QString::number(originalSize.width()));
        image->setText("originalHeight", QString::number(originalSize.height()));
        image->setText("lastModified", time);

        if(imgInfo.type() == ANIMATED)
            image->setText("label", " [a]");
        else if(imgInfo.type() == VIDEO)
            image->setText("label", " [v]");

        if(cache) {
            // save thumbnail if it makes sense
            // FIXME: avoid too much i/o
            if(originalSize.width() > size || originalSize.height() > size)
                cache->saveThumbnail(image.get(), thumbnailId);
        }
    }
    auto && tmpPixmap = new QPixmap();
    *tmpPixmap = QPixmap::fromImage(*image);
    tmpPixmap->setDevicePixelRatio(qApp->devicePixelRatio());

    QString label;
    if(tmpPixmap->width() == 0) {
        label = "error";
    } else  {
        // put info into Thumbnail object
        label = image->text("originalWidth") +
                "x" +
                image->text("originalHeight") +
                image->text("label");
    }
    std::shared_ptr<QPixmap> pixmapPtr(tmpPixmap);
    std::shared_ptr<Thumbnail> thumbnail(new Thumbnail(imgInfo.fileName(), label, size, pixmapPtr));
    return thumbnail;
}

ThumbnailerRunnable::~ThumbnailerRunnable() {
}

std::pair<QImage*, QSize> ThumbnailerRunnable::createThumbnail(QString path, const char *format, int size, bool squared) {
    const bool virtualPath = VirtualFs::isVirtual(path);
    const QString formatString = format ? QString::fromLatin1(format) : QString();

    if(EncryptedImage::isSupportedFormat(formatString)) {
        QImage *fullSize = nullptr;
        if(virtualPath)
            fullSize = new QImage(EncryptedImage::decodeData(VirtualFs::readAll(path), formatString, path));
        else
            fullSize = new QImage(EncryptedImage::decode(path, formatString));
        if(fullSize->isNull()) {
            delete fullSize;
            return std::make_pair(new QImage(), QSize());
        }
        if(fullSize->format() == QImage::Format_Indexed8) {
            auto newFmt = fullSize->hasAlphaChannel() ? QImage::Format_ARGB32 : QImage::Format_RGB32;
            QImage *converted = new QImage(fullSize->convertToFormat(newFmt));
            delete fullSize;
            fullSize = converted;
        }

        QSize originalSize = fullSize->size();
        Qt::AspectRatioMode ARMode = squared?
                    (Qt::KeepAspectRatioByExpanding):(Qt::KeepAspectRatio);
        QSize scaledSize = originalSize.scaled(size, size, ARMode);
        QImage *result = nullptr;
        if(squared) {
            QRect clip(0, 0, size, size);
            QRect scaledRect(QPoint(0,0), scaledSize);
            clip.moveCenter(scaledRect.center());
            QImage scaled = fullSize->scaled(scaledSize, Qt::IgnoreAspectRatio, Qt::SmoothTransformation);
            result = ImageLib::croppedRaw(&scaled, clip);
        } else {
            result = new QImage(fullSize->scaled(scaledSize, Qt::IgnoreAspectRatio, Qt::SmoothTransformation));
        }
        delete fullSize;
        return std::make_pair(result, originalSize);
    }

    // Archive entries are not real files, image readers have to work on a
    // buffer holding the decompressed entry.
    QByteArray fileData;
    QBuffer buffer;
    if(virtualPath) {
        fileData = VirtualFs::readAll(path);
        buffer.setData(fileData);
        buffer.open(QIODevice::ReadOnly);
    }
    auto newReader = [&]() -> QImageReader* {
        if(virtualPath) {
            buffer.seek(0);
            return new QImageReader(&buffer, format);
        }
        return new QImageReader(path, format);
    };

    QImageReader *reader = newReader();
    Qt::AspectRatioMode ARMode = squared?
                (Qt::KeepAspectRatioByExpanding):(Qt::KeepAspectRatio);
    QImage *result = nullptr;
    QSize originalSize;
    bool indexed = (reader->imageFormat() == QImage::Format_Indexed8);
    bool manualResize = indexed || !reader->supportsOption(QImageIOHandler::Size);
    if(!manualResize) { // resize during read via QImageReader (faster)
        QSize scaledSize = reader->size().scaled(size, size, ARMode);
        reader->setScaledSize(scaledSize);
        if(squared) {
            QRect clip(0, 0, size, size);
            QRect scaledRect(QPoint(0,0), scaledSize);
            clip.moveCenter(scaledRect.center());
            reader->setScaledClipRect(clip);
        }
        originalSize = reader->size();
        result = new QImage();
        if(!reader->read(result)) {
            // If read() returns false there's no guarantee that size conversion worked properly.
            // So we fallback to manual.
            // Se far I've seen this happen only on some weird (corrupted?) jpeg saved from camera
            manualResize = true;
            delete result;
            result = nullptr;
            // Force reset reader because it is really finicky
            // and can fail on the second read attempt (yeah wtf)
            delete reader;
            reader = newReader();
        }
    }
    if(manualResize) { // manual resize & crop. slower but should just work
        QImage *fullSize = new QImage();
        reader->read(fullSize);
        // AVIF / JPEG XL have no Qt plugin here; the fallback decoder reads the
        // whole entry (or file) and the result is scaled below as usual.
        if(fullSize->isNull()) {
            QString extraFormat = formatString;
            if(!ImageDecoders::isSupportedFormat(extraFormat)) {
                extraFormat = ImageDecoders::detectFormat(
                            virtualPath ? fileData.left(128) : VirtualFs::readHead(path, 128));
            }
            if(ImageDecoders::isSupportedFormat(extraFormat)) {
                delete fullSize;
                fullSize = new QImage(virtualPath
                                      ? ImageDecoders::decodeData(fileData, extraFormat)
                                      : ImageDecoders::decodeFile(path, extraFormat));
            }
        }
        if(fullSize->isNull() && !virtualPath) {
            // The extension can lie: retry containers disguised as png.
            const QString containerFormat = EncryptedImage::detectFormat(path);
            if(!containerFormat.isEmpty()) {
                delete fullSize;
                fullSize = new QImage(EncryptedImage::decode(path, containerFormat));
            }
        }
        if(indexed) {
            auto newFmt = QImage::Format_RGB32;
            if(fullSize->hasAlphaChannel())
                newFmt = QImage::Format_ARGB32;
            auto tmp = new QImage(fullSize->convertToFormat(newFmt));
            delete fullSize;
            fullSize = tmp;
        }
        originalSize = fullSize->size();
        QSize scaledSize = fullSize->size().scaled(size, size, ARMode);
        if(squared) {
            QRect clip(0, 0, size, size);
            QRect scaledRect(QPoint(0,0), scaledSize);
            clip.moveCenter(scaledRect.center());
            QImage scaled = QImage(fullSize->scaled(scaledSize, Qt::IgnoreAspectRatio, Qt::SmoothTransformation));
            result = ImageLib::croppedRaw(&scaled, clip);
        } else {
            result = new QImage(fullSize->scaled(scaledSize, Qt::IgnoreAspectRatio, Qt::SmoothTransformation));
        }
        delete fullSize;
    }
    // force reader to close file so it can be deleted later
    delete reader;
    return std::make_pair(result, originalSize);
}

std::pair<QImage*, QSize> ThumbnailerRunnable::createVideoThumbnail(QString path, int size, bool squared) {
    // mpv only accepts a real file name, so archive entries are extracted to
    // the cache directory first (VirtualFs keeps those files around for a
    // while and trims them itself).
    QString videoPath = path;
    if(VirtualFs::isVirtual(path)) {
        videoPath = VirtualFs::materialize(path);
        if(videoPath.isEmpty())
            return std::make_pair(new QImage(), QSize());
    }
    const QString mpvPath = settings->mpvBinary();
    const QString ffmpegPath = settings->ffmpegBinary();
    if(mpvPath.isEmpty() && ffmpegPath.isEmpty())
        return std::make_pair(new QImage(), QSize());

    QFileInfo fi(videoPath);
    QImageReader reader;
    // Unique per source: thumbnail threads run in parallel and a shared name
    // (same file name in two folders) would make them read each other's frame.
    const QString tempId = QString(QCryptographicHash::hash(path.toUtf8(), QCryptographicHash::Md5).toHex());
    QString tmpFilePath = settings->tmpDir() + "video_" + tempId + ".png";
    QFile::remove(tmpFilePath);
    QString tmpFilePathEsc = tmpFilePath;
    tmpFilePathEsc.replace("%", "%%");
    QProcess process;
    process.setProcessChannelMode(QProcess::MergedChannels);
    if(!mpvPath.isEmpty()) {
        process.start(mpvPath,
                      QStringList() << "--start=30%"
                                    << "--frames=1"
                                    << "--aid=no"
                                    << "--sid=no"
                                    << "--no-config"
                                    << "--load-scripts=no"
                                    << "--no-terminal"
                                    << "--o=" + tmpFilePathEsc
                                    << videoPath
                      );
        process.waitForFinished(15000);
    } else {
        // No mpv: ffmpeg can still grab a frame. It cannot seek to a
        // percentage, so take a frame one second in and retry from the start
        // for clips that are shorter than that.
        for(const int seek : {1, 0}) {
            process.start(ffmpegPath, QStringList() << "-nostdin" << "-loglevel" << "error"
                                                   << "-y" << "-ss" << QString::number(seek)
                                                   << "-i" << videoPath
                                                   << "-frames:v" << "1" << "-an" << tmpFilePath);
            process.waitForFinished(15000);
            if(QFileInfo(tmpFilePath).size() > 0)
                break;
        }
    }
    process.close();

    // The grabber failed (unsupported codec, broken file, ...): report an empty
    // thumbnail instead of feeding a broken PNG to the reader.
    if(QFileInfo(tmpFilePath).size() <= 0)
        return std::make_pair(new QImage(), QSize());

    reader.setFileName(tmpFilePath);
    reader.setFormat("png");
    Qt::AspectRatioMode ARMode = squared?
                (Qt::KeepAspectRatioByExpanding):(Qt::KeepAspectRatio);
    QImage *result = nullptr;

    // scale & crop
    QSize scaledSize = reader.size().scaled(size, size, ARMode);
    reader.setScaledSize(scaledSize);
    if(squared) {
        QRect clip(0, 0, size, size);
        QRect scaledRect(QPoint(0,0), scaledSize);
        clip.moveCenter(scaledRect.center());
        reader.setScaledClipRect(clip);
    }
    QSize originalSize = reader.size();
    result = new QImage(reader.read());


    // force reader to close file so it can be deleted later
    reader.setFileName("");

    // remove temporary file
    QFile tmpFile(tmpFilePath);
    tmpFile.remove();

    return std::make_pair(result, originalSize);
}
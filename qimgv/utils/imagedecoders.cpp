#include "imagedecoders.h"

#include <QDebug>
#include <QFile>
#include <QFileInfo>
#include <QImageReader>
#include <QThread>
#include <QTransform>

#include <cstring>
#include <vector>

#ifdef USE_LIBAVIF
#include <avif/avif.h>
#endif

#ifdef USE_LIBJXL
#include <jxl/decode.h>
#include <jxl/encode.h>
#endif

namespace {

// Sanity limit: anything bigger than this is not a picture we want to decode
// into memory (a malformed header should not be able to kill the app).
const qint64 kMaxPixels = 512LL * 1024 * 1024;

bool qtHasFormat(const char *format) {
    return QImageReader::supportedImageFormats().contains(QByteArray(format));
}

bool avifAvailable() {
#ifdef USE_LIBAVIF
    return !qtHasFormat("avif");
#else
    return false;
#endif
}

bool jxlAvailable() {
#ifdef USE_LIBJXL
    return !qtHasFormat("jxl");
#else
    return false;
#endif
}

// ISO-BMFF "ftyp" box: size(4) 'ftyp' major_brand(4) minor(4) compatible(4*n)
bool looksLikeAvif(const QByteArray &header) {
    if(header.size() < 12)
        return false;
    if(std::memcmp(header.constData() + 4, "ftyp", 4) != 0)
        return false;
    const QByteArray brands = header.mid(8, qMin(header.size() - 8, 128));
    return brands.contains("avif") || brands.contains("avis");
}

// JPEG XL: bare codestream (0xFF 0x0A) or the 'JXL ' box container.
bool looksLikeJxl(const QByteArray &header) {
    if(header.size() >= 2 && static_cast<unsigned char>(header.at(0)) == 0xFF
            && static_cast<unsigned char>(header.at(1)) == 0x0A)
        return true;
    if(header.size() >= 12 && std::memcmp(header.constData() + 4, "JXL ", 4) == 0)
        return true;
    return false;
}

#ifdef USE_LIBAVIF
QImage convertAvifImage(const avifImage *image, QString *error) {
    if(image->width == 0 || image->height == 0) {
        if(error)
            *error = QStringLiteral("empty image");
        return QImage();
    }
    if(qint64(image->width) * qint64(image->height) > kMaxPixels) {
        if(error)
            *error = QStringLiteral("image too large");
        return QImage();
    }

    const bool hasAlpha = image->alphaPlane != nullptr;
    avifRGBImage rgb;
    avifRGBImageSetDefaults(&rgb, image);
    rgb.depth = 8;
    rgb.format = hasAlpha ? AVIF_RGB_FORMAT_RGBA : AVIF_RGB_FORMAT_RGB;
    rgb.ignoreAlpha = hasAlpha ? AVIF_FALSE : AVIF_TRUE;
    rgb.maxThreads = 2;

    avifResult result = avifRGBImageAllocatePixels(&rgb);
    if(result != AVIF_RESULT_OK) {
        if(error)
            *error = QString::fromUtf8(avifResultToString(result));
        return QImage();
    }

    QImage out;
    result = avifImageYUVToRGB(image, &rgb);
    if(result == AVIF_RESULT_OK) {
        const int channels = hasAlpha ? 4 : 3;
        out = QImage(int(rgb.width), int(rgb.height),
                     hasAlpha ? QImage::Format_RGBA8888 : QImage::Format_RGB888);
        if(out.isNull()) {
            if(error)
                *error = QStringLiteral("out of memory");
        } else {
            const int rowBytes = int(rgb.width) * channels;
            for(uint32_t y = 0; y < rgb.height; ++y) {
                std::memcpy(out.scanLine(int(y)),
                            rgb.pixels + size_t(y) * rgb.rowBytes,
                            size_t(rowBytes));
            }
        }
    } else if(error) {
        *error = QString::fromUtf8(avifResultToString(result));
    }

    avifRGBImageFreePixels(&rgb);
    return out;
}

QImage decodeAvif(const QByteArray &data, QString *error) {
    if(data.isEmpty()) {
        if(error)
            *error = QStringLiteral("no data");
        return QImage();
    }
    avifDecoder *decoder = avifDecoderCreate();
    if(!decoder) {
        if(error)
            *error = QStringLiteral("cannot create decoder");
        return QImage();
    }
    decoder->maxThreads = qMax(1, QThread::idealThreadCount() / 2);

    avifImage *image = avifImageCreateEmpty();
    avifResult result = avifDecoderReadMemory(decoder, image,
                                              reinterpret_cast<const uint8_t *>(data.constData()),
                                              size_t(data.size()));
    QImage out;
    if(result != AVIF_RESULT_OK) {
        if(error)
            *error = QString::fromUtf8(avifResultToString(result));
    } else {
        out = convertAvifImage(image, error);
        // 'irot' / 'imir' are not applied by libavif, the reader has to do it.
        if(!out.isNull()) {
            if((image->transformFlags & AVIF_TRANSFORM_IROT) && image->irot.angle) {
                // stored angle is counter-clockwise in 90 degree steps
                out = out.transformed(QTransform().rotate(-90.0 * image->irot.angle));
            }
            if(image->transformFlags & AVIF_TRANSFORM_IMIR) {
                // axis 0: exchange top and bottom, axis 1: left and right
                out = out.mirrored(image->imir.axis ? true : false,
                                   image->imir.axis ? false : true);
            }
        }
    }
    avifImageDestroy(image);
    avifDecoderDestroy(decoder);
    return out;
}
#endif // USE_LIBAVIF

#ifdef USE_LIBJXL
QImage decodeJxl(const QByteArray &data, QString *error) {
    if(data.isEmpty()) {
        if(error)
            *error = QStringLiteral("no data");
        return QImage();
    }
    JxlDecoder *decoder = JxlDecoderCreate(nullptr);
    if(!decoder) {
        if(error)
            *error = QStringLiteral("cannot create decoder");
        return QImage();
    }

    QImage out;
    QString lastError;
    JxlPixelFormat pixelFormat = {4, JXL_TYPE_UINT8, JXL_LITTLE_ENDIAN, 0};
    std::vector<uint8_t> buffer;
    bool done = false;
    uint32_t width = 0, height = 0;
    int channels = 4;
    int orientation = 1;

    JxlColorEncoding colorEncoding;
    JxlColorEncodingSetToSRGB(&colorEncoding, JXL_FALSE);
    JxlDecoderSetPreferredColorProfile(decoder, &colorEncoding);

    JxlDecoderSubscribeEvents(decoder, JXL_DEC_BASIC_INFO | JXL_DEC_FULL_IMAGE);
    JxlDecoderSetInput(decoder, reinterpret_cast<const uint8_t *>(data.constData()), size_t(data.size()));
    JxlDecoderCloseInput(decoder);

    for(;;) {
        const JxlDecoderStatus status = JxlDecoderProcessInput(decoder);
        if(status == JXL_DEC_BASIC_INFO) {
            JxlBasicInfo info;
            if(JxlDecoderGetBasicInfo(decoder, &info) != JXL_DEC_SUCCESS) {
                lastError = QStringLiteral("bad basic info");
                break;
            }
            width = info.xsize;
            height = info.ysize;
            channels = info.alpha_bits ? 4 : 3;
            orientation = int(info.orientation);
            pixelFormat.num_channels = uint32_t(channels);
            if(qint64(width) * qint64(height) > kMaxPixels) {
                lastError = QStringLiteral("image too large");
                break;
            }
        } else if(status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
            size_t size = 0;
            if(JxlDecoderImageOutBufferSize(decoder, &pixelFormat, &size) != JXL_DEC_SUCCESS) {
                lastError = QStringLiteral("cannot size output buffer");
                break;
            }
            buffer.resize(size);
            if(JxlDecoderSetImageOutBuffer(decoder, &pixelFormat, buffer.data(), buffer.size())
                    != JXL_DEC_SUCCESS) {
                lastError = QStringLiteral("cannot set output buffer");
                break;
            }
        } else if(status == JXL_DEC_FULL_IMAGE) {
            // first frame is enough, animated files show their first frame
            done = true;
            break;
        } else if(status == JXL_DEC_SUCCESS) {
            done = !buffer.empty();
            break;
        } else if(status == JXL_DEC_ERROR) {
            lastError = QStringLiteral("decode error");
            break;
        } else if(status == JXL_DEC_NEED_MORE_INPUT) {
            lastError = QStringLiteral("truncated file");
            break;
        }
    }

    if(done && width > 0 && height > 0) {
        out = QImage(int(width), int(height),
                     channels == 4 ? QImage::Format_RGBA8888 : QImage::Format_RGB888);
        if(out.isNull()) {
            lastError = QStringLiteral("out of memory");
        } else {
            const size_t sourceRowBytes = size_t(width) * size_t(channels);
            if(buffer.size() < sourceRowBytes * size_t(height)) {
                out = QImage();
                lastError = QStringLiteral("short output buffer");
            } else {
                for(uint32_t y = 0; y < height; ++y) {
                    std::memcpy(out.scanLine(int(y)),
                                buffer.data() + sourceRowBytes * size_t(y),
                                sourceRowBytes);
                }
            }
        }
    } else if(out.isNull() && lastError.isEmpty()) {
        lastError = QStringLiteral("nothing decoded");
    }

    JxlDecoderDestroy(decoder);

    // JXL stores the EXIF orientation in the header and expects the reader to
    // apply it. AVIF uses irot/imir, handled in decodeAvif().
    if(!out.isNull() && orientation > 1 && orientation <= 8) {
        switch(orientation) {
        case JXL_ORIENT_FLIP_HORIZONTAL:
            out = out.mirrored(true, false);
            break;
        case JXL_ORIENT_ROTATE_180:
            out = out.transformed(QTransform().rotate(180));
            break;
        case JXL_ORIENT_FLIP_VERTICAL:
            out = out.mirrored(false, true);
            break;
        case JXL_ORIENT_TRANSPOSE:
            out = out.transformed(QTransform(0, 1, 1, 0, 0, 0));
            break;
        case JXL_ORIENT_ROTATE_90_CW:
            out = out.transformed(QTransform().rotate(90));
            break;
        case JXL_ORIENT_ANTI_TRANSPOSE:
            out = out.transformed(QTransform(0, -1, -1, 0, 0, 0));
            break;
        case JXL_ORIENT_ROTATE_90_CCW:
            out = out.transformed(QTransform().rotate(270));
            break;
        default:
            break;
        }
    }

    if(out.isNull() && error)
        *error = lastError;
    return out;
}
#endif // USE_LIBJXL

} // namespace

namespace ImageDecoders {

QStringList extraFormats() {
    QStringList formats;
    if(avifAvailable())
        formats << "avif";
    if(jxlAvailable())
        formats << "jxl";
    return formats;
}

bool isSupportedFormat(const QString &format) {
    const QString f = format.toLower();
    if(f == "avif")
        return avifAvailable();
    if(f == "jxl")
        return jxlAvailable();
    return false;
}

QString detectFormat(const QByteArray &header) {
    if(avifAvailable() && looksLikeAvif(header))
        return "avif";
    if(jxlAvailable() && looksLikeJxl(header))
        return "jxl";
    return QString();
}

QImage decodeData(const QByteArray &data, const QString &format) {
    QString error;
    QString f = format.toLower();
    if(f.isEmpty()) {
        f = detectFormat(data.left(128));
        if(f.isEmpty())
            return QImage();
    }
    QImage image;
#ifdef USE_LIBAVIF
    if(f == "avif")
        image = decodeAvif(data, &error);
#endif
#ifdef USE_LIBJXL
    if(f == "jxl")
        image = decodeJxl(data, &error);
#endif
    if(image.isNull())
        qDebug() << "[ImageDecoders] failed to decode" << f << ":" << error;
    return image;
}

QImage decodeFile(const QString &path, const QString &format) {
    QFile file(path);
    if(!file.open(QIODevice::ReadOnly))
        return QImage();
    const QByteArray data = file.readAll();
    file.close();
    return decodeData(data, format);
}

} // namespace ImageDecoders

#pragma once

#include <QByteArray>
#include <QImage>
#include <QString>
#include <QStringList>

/*
 * Image formats that this Qt build cannot decode on its own.
 *
 * Qt5 in this toolchain ships no AVIF or JPEG XL image plugin, so QImageReader
 * simply refuses those files even though Windows Explorer can preview them
 * (the OS has the AV1 / JPEG XL extensions). Both are decoded here through the
 * libraries the project already links (libavif, libjxl).
 *
 * The rest of the code treats the result exactly like any other image: the
 * decoders are only used as a fallback after QImageReader failed, and only for
 * the formats Qt is missing, so a Qt build that does have the plugins keeps
 * using them (and keeps their animation support).
 */
namespace ImageDecoders {

// Formats this build can decode but QImageReader cannot (only those).
// Used to extend Settings::supportedFormats() and the file scanner.
QStringList extraFormats();

// True for "avif"/"jxl" when the matching decoder is compiled in and Qt has no
// plugin for it.
bool isSupportedFormat(const QString &format);

// Sniffs the container magic. Returns "avif", "jxl" or an empty string.
// Cheap: only the first bytes of a file are needed.
QString detectFormat(const QByteArray &header);

// Both return a null QImage on failure; format may be empty to sniff.
QImage decodeData(const QByteArray &data, const QString &format = QString());
QImage decodeFile(const QString &path, const QString &format = QString());

} // namespace ImageDecoders

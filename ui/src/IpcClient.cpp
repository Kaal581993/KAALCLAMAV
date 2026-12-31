#include "IpcClient.h"
#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFileInfo>
#include <QJsonDocument>
#include <QStandardPaths>
#include <QThread>
#include <QTimer>

#ifdef Q_OS_UNIX
#include <unistd.h>
#endif

IpcClient::IpcClient(QObject *parent) : QObject(parent) {
    m_endpoint = defaultEndpoint();
    connect(&m_socket, &QLocalSocket::readyRead, this, &IpcClient::onReadyRead);
    connect(&m_socket, &QLocalSocket::connected, this, &IpcClient::onConnected);
    connect(&m_socket, &QLocalSocket::disconnected, this, &IpcClient::onDisconnected);
}

IpcClient::~IpcClient() {
    if (m_managedDaemon && m_managedDaemon->state() != QProcess::NotRunning) {
        m_managedDaemon->terminate();
        m_managedDaemon->waitForFinished(1500);
    }
}

QString IpcClient::defaultEndpoint() const {
#ifdef Q_OS_WIN
    return QStringLiteral("\\\\.\\pipe\\kaalclamav");
#else
    QString xdg = qEnvironmentVariable("XDG_RUNTIME_DIR");
    if (geteuid() == 0)
        return QStringLiteral("/run/kaalclamav/kaalclamav.sock");
    if (!xdg.isEmpty())
        return xdg + QStringLiteral("/kaalclamav.sock");
    return QStringLiteral("/tmp/kaalclamav-%1.sock").arg(static_cast<qulonglong>(getuid()));
#endif
}

bool IpcClient::isConnected() const {
    return m_socket.state() == QLocalSocket::ConnectedState;
}

void IpcClient::connectToDaemon(const QString &endpoint) {
    if (!endpoint.isEmpty())
        m_endpoint = endpoint;
    if (m_socket.state() == QLocalSocket::ConnectedState)
        return;
    m_socket.abort();
    m_socket.connectToServer(m_endpoint);
    m_socket.waitForConnected(400);
}

bool IpcClient::ensureDaemonRunning(const QString &daemonBinary) {
    connectToDaemon();
    if (isConnected())
        return true;

    QString bin = daemonBinary;
    if (bin.isEmpty()) {
        QString appDir = QCoreApplication::applicationDirPath();
        QStringList candidates = {
            appDir + "/kaal-security-agent",
            appDir + "/../kaal-security-agent",
            QDir::currentPath() + "/build-native/kaal-security-agent",
            QDir::currentPath() + "/build/kaal-security-agent",
            QDir::currentPath() + "/kaal-security-agent",
            QStandardPaths::findExecutable("kaal-security-agent"),
            appDir + "/kaalclamav",
            QStandardPaths::findExecutable("kaalclamav"),
        };
        for (const QString &c : candidates) {
            if (!c.isEmpty() && QFileInfo::exists(c) && QFileInfo(c).isExecutable()) {
                bin = c;
                break;
            }
        }
    }
    if (bin.isEmpty())
        return false;

    if (!m_managedDaemon)
        m_managedDaemon = new QProcess(this);
    if (m_managedDaemon->state() == QProcess::NotRunning) {
        QStringList args = {"--watch", "--ipc", "--ipc-socket", m_endpoint, "--duration", "0"};
        m_managedDaemon->start(bin, args);
        if (!m_managedDaemon->waitForStarted(2000))
            return false;
    }

    for (int i = 0; i < 20; ++i) {
        QThread::msleep(100);
        connectToDaemon();
        if (isConnected())
            return true;
    }
    return false;
}

QJsonObject IpcClient::callSync(const QString &method, const QJsonObject &params, int timeoutMs) {
    if (!isConnected())
        connectToDaemon();
    if (!isConnected())
        return QJsonObject{{"ok", false}, {"error", "not_connected"}};

    QJsonObject req = params;
    qint64 id = m_nextId++;
    req["id"] = id;
    req["method"] = method;

    QByteArray line = QJsonDocument(req).toJson(QJsonDocument::Compact) + '\n';
    m_socket.write(line);
    m_socket.flush();

    QElapsedTimer timer;
    timer.start();
    while (timer.elapsed() < timeoutMs) {
        if (m_pendingReplies.contains(id))
            return m_pendingReplies.take(id);
        m_socket.waitForReadyRead(50);
        onReadyRead();
        if (m_pendingReplies.contains(id))
            return m_pendingReplies.take(id);
    }
    return QJsonObject{{"ok", false}, {"error", "timeout"}};
}

void IpcClient::onReadyRead() {
    m_rxBuffer.append(m_socket.readAll());
    while (true) {
        int nl = m_rxBuffer.indexOf('\n');
        if (nl < 0)
            break;
        QByteArray msg = m_rxBuffer.left(nl).trimmed();
        m_rxBuffer.remove(0, nl + 1);
        if (msg.isEmpty())
            continue;
        QJsonDocument doc = QJsonDocument::fromJson(msg);
        if (doc.isObject()) {
            QJsonObject obj = doc.object();
            if (obj.contains("event") && obj["event"].toString() == "alert.new")
                emit alertReceived(obj);
            else if (obj.contains("id"))
                m_pendingReplies.insert(obj["id"].toInteger(), obj);
        }
    }
}

void IpcClient::onConnected() {
    emit connectionChanged(true);
}

void IpcClient::onDisconnected() {
    emit connectionChanged(false);
}

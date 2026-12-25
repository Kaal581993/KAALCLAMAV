#ifndef KAAL_UI_IPC_CLIENT_H
#define KAAL_UI_IPC_CLIENT_H

#include <QHash>
#include <QJsonObject>
#include <QLocalSocket>
#include <QObject>
#include <QProcess>
#include <QString>

class IpcClient : public QObject {
    Q_OBJECT
public:
    explicit IpcClient(QObject *parent = nullptr);
    ~IpcClient() override;

    QString defaultEndpoint() const;
    bool isConnected() const;
    bool ensureDaemonRunning(const QString &daemonBinary = QString());
    QJsonObject callSync(const QString &method, const QJsonObject &params = QJsonObject(),
                         int timeoutMs = 3000);
    void connectToDaemon(const QString &endpoint = QString());

signals:
    void connectionChanged(bool connected);
    void alertReceived(const QJsonObject &alert);

private slots:
    void onReadyRead();
    void onConnected();
    void onDisconnected();

private:
    QLocalSocket m_socket;
    QProcess *m_managedDaemon = nullptr;
    QByteArray m_rxBuffer;
    QHash<qint64, QJsonObject> m_pendingReplies;
    QString m_endpoint;
    qint64 m_nextId = 1;
};

#endif

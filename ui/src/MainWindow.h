#ifndef KAAL_UI_MAIN_WINDOW_H
#define KAAL_UI_MAIN_WINDOW_H

#include "IpcClient.h"
#include <QCheckBox>
#include <QJsonArray>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMainWindow>
#include <QPlainTextEdit>
#include <QProcess>
#include <QProgressBar>
#include <QPushButton>
#include <QSpinBox>
#include <QStackedWidget>
#include <QTableWidget>
#include <QTimer>

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget *parent = nullptr);

private slots:
    void refreshStatus();
    void startScanMode(const QString &mode);
    void cancelScan();
    void runUpdater();
    void openSendLogsDialog();
    void dismissSelectedAlert();
    void clearAllAlerts();
    void clearCoverageGaps();
    void updateSelectedAlertExplanation();
    void refreshQuarantine();
    void restoreSelectedQuarantine();
    void deleteSelectedQuarantine();
    void saveSettings();

private:
    void setupUi();
    void applyDarkTheme();
    void appendLog(const QString &line);
    QString findUpdaterBinary() const;
    QString defaultStateDir() const;
    QWidget *buildDashboardPage();
    QWidget *buildScansPage();
    QWidget *buildAlertsQuarantinePage();
    QWidget *buildUpdaterSettingsPage();

    IpcClient m_ipc;
    QTimer m_pollTimer;
    QProcess *m_updaterProc = nullptr;
    QString m_updaterOutputBuf;
    QString m_lastAlertsSignature;
    QString m_lastGapsSignature;
    QJsonArray m_alertsCache;
    bool m_scanEverStarted = false;
    QStringList m_sessionLogs;

    QListWidget *m_navList = nullptr;
    QStackedWidget *m_stack = nullptr;

    /* Dashboard widgets */
    QLabel *m_statusBadge = nullptr;
    QLabel *m_engineVal = nullptr;
    QLabel *m_hooksVal = nullptr;
    QLabel *m_updateVal = nullptr;
    QLabel *m_tbwDriveVal = nullptr;
    QLabel *m_tbwMetricsVal = nullptr;
    QProgressBar *m_tbwWearBar = nullptr;
    QLabel *m_statsSummary = nullptr;

    /* Scan widgets */
    QProgressBar *m_scanProgress = nullptr;
    QLabel *m_scanStatusLabel = nullptr;
    QPushButton *m_btnQuickScan = nullptr;
    QPushButton *m_btnAppScan = nullptr;
    QPushButton *m_btnFullScan = nullptr;
    QPushButton *m_btnCancelScan = nullptr;
    QPlainTextEdit *m_logView = nullptr;

    /* Alerts & Quarantine widgets */
    QTableWidget *m_alertsTable = nullptr;
    QLabel *m_alertExplainTitle = nullptr;
    QLabel *m_alertExplainBody = nullptr;
    QTableWidget *m_coverageTable = nullptr;
    QTableWidget *m_quarantineTable = nullptr;

    /* Updater & Settings widgets */
    QLabel *m_updaterResultLabel = nullptr;
    QLineEdit *m_editManifestUrl = nullptr;
    QLineEdit *m_editPubkeyHex = nullptr;
    QCheckBox *m_chkQuarantineOnMatch = nullptr;
    QSpinBox *m_spinUpdateHours = nullptr;
};

#endif

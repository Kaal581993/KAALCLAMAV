#ifndef KAAL_UI_MAIN_WINDOW_H
#define KAAL_UI_MAIN_WINDOW_H

#include "IpcClient.h"
#include <QCheckBox>
#include <QLabel>
#include <QListWidget>
#include <QMainWindow>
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
    void refreshQuarantine();
    void restoreSelectedQuarantine();
    void deleteSelectedQuarantine();
    void saveSettings();

private:
    void setupUi();
    void applyDarkTheme();
    QWidget *buildDashboardPage();
    QWidget *buildScansPage();
    QWidget *buildAlertsQuarantinePage();
    QWidget *buildUpdaterSettingsPage();

    IpcClient m_ipc;
    QTimer m_pollTimer;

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

    /* Alerts & Quarantine widgets */
    QTableWidget *m_alertsTable = nullptr;
    QTableWidget *m_quarantineTable = nullptr;

    /* Updater & Settings widgets */
    QLabel *m_updaterResultLabel = nullptr;
    QCheckBox *m_chkQuarantineOnMatch = nullptr;
    QSpinBox *m_spinUpdateHours = nullptr;
};

#endif

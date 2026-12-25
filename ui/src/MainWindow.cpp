#include "MainWindow.h"
#include <QApplication>
#include <QDateTime>
#include <QFrame>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QMessageBox>
#include <QVBoxLayout>

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent) {
    setWindowTitle("KAALCLAMAV Security Suite");
    resize(1160, 740);
    applyDarkTheme();
    setupUi();

    connect(&m_ipc, &IpcClient::alertReceived, this, [this](const QJsonObject &) {
        refreshStatus();
    });
    connect(&m_pollTimer, &QTimer::timeout, this, &MainWindow::refreshStatus);
    m_pollTimer.start(1500);

    m_ipc.ensureDaemonRunning();
    refreshStatus();
    refreshQuarantine();
}

void MainWindow::applyDarkTheme() {
    setStyleSheet(R"(
        QMainWindow, QWidget {
            background-color: #0d1117;
            color: #e6edf3;
            font-family: "Inter", "Segoe UI", "Noto Sans", sans-serif;
            font-size: 13px;
        }
        QListWidget#navList {
            background-color: #161b22;
            border: none;
            border-right: 1px solid #30363d;
            padding: 12px 8px;
            font-size: 14px;
            font-weight: 600;
        }
        QListWidget#navList::item {
            padding: 12px 14px;
            border-radius: 8px;
            margin-bottom: 4px;
            color: #8b949e;
        }
        QListWidget#navList::item:selected {
            background-color: #1f6feb;
            color: #ffffff;
        }
        QFrame.card, QGroupBox {
            background-color: #161b22;
            border: 1px solid #30363d;
            border-radius: 10px;
            padding: 14px;
        }
        QGroupBox::title {
            subcontrol-origin: margin;
            left: 12px;
            padding: 0 6px;
            color: #58a6ff;
            font-weight: 700;
        }
        QPushButton {
            background-color: #21262d;
            border: 1px solid #30363d;
            border-radius: 7px;
            padding: 9px 16px;
            font-weight: 600;
            color: #e6edf3;
        }
        QPushButton:hover { background-color: #30363d; }
        QPushButton#primaryBtn {
            background-color: #238636;
            border-color: #2ea043;
            color: #ffffff;
        }
        QPushButton#primaryBtn:hover { background-color: #2ea043; }
        QPushButton#dangerBtn {
            background-color: #b62324;
            border-color: #f85149;
            color: #ffffff;
        }
        QProgressBar {
            background-color: #0d1117;
            border: 1px solid #30363d;
            border-radius: 6px;
            text-align: center;
            height: 20px;
        }
        QProgressBar::chunk {
            background-color: #2f81f7;
            border-radius: 5px;
        }
        QTableWidget {
            background-color: #0d1117;
            gridline-color: #21262d;
            border: 1px solid #30363d;
            border-radius: 6px;
        }
        QHeaderView::section {
            background-color: #161b22;
            color: #8b949e;
            padding: 6px;
            border: none;
            border-bottom: 1px solid #30363d;
            font-weight: 700;
        }
    )");
}

void MainWindow::setupUi() {
    auto *central = new QWidget(this);
    auto *root = new QHBoxLayout(central);
    root->setContentsMargins(0, 0, 0, 0);
    root->setSpacing(0);

    auto *sidebar = new QWidget(central);
    sidebar->setFixedWidth(230);
    auto *sideLayout = new QVBoxLayout(sidebar);
    sideLayout->setContentsMargins(0, 0, 0, 0);
    sideLayout->setSpacing(0);

    auto *brandBox = new QWidget(sidebar);
    brandBox->setStyleSheet(
        "background-color:#161b22; border-right:1px solid #30363d; border-bottom:1px solid #30363d;");
    auto *brandLay = new QHBoxLayout(brandBox);
    brandLay->setContentsMargins(12, 14, 12, 14);
    brandLay->setSpacing(10);
    auto *logoLbl = new QLabel(brandBox);
    logoLbl->setStyleSheet("border:none;");
    logoLbl->setPixmap(QPixmap(":/icons/kaalclamav.png")
                           .scaled(38, 38, Qt::KeepAspectRatio, Qt::SmoothTransformation));
    auto *brand = new QLabel("KAALCLAMAV\nKernel & Agentic Shield", brandBox);
    brand->setStyleSheet("border:none; font-size:13px; font-weight:800; color:#58a6ff;");
    brandLay->addWidget(logoLbl);
    brandLay->addWidget(brand, 1);
    sideLayout->addWidget(brandBox);

    m_navList = new QListWidget(sidebar);
    m_navList->setObjectName("navList");
    m_navList->addItems(
        {"Dashboard & TBW", "Scans & Apps", "Alerts & Quarantine", "Updater & Settings"});
    m_navList->setCurrentRow(0);
    sideLayout->addWidget(m_navList, 1);

    m_stack = new QStackedWidget(central);
    m_stack->addWidget(buildDashboardPage());
    m_stack->addWidget(buildScansPage());
    m_stack->addWidget(buildAlertsQuarantinePage());
    m_stack->addWidget(buildUpdaterSettingsPage());

    connect(m_navList, &QListWidget::currentRowChanged, m_stack,
            &QStackedWidget::setCurrentIndex);

    root->addWidget(sidebar);
    root->addWidget(m_stack, 1);
    setCentralWidget(central);
}

QWidget *MainWindow::buildDashboardPage() {
    auto *page = new QWidget();
    auto *lay = new QVBoxLayout(page);
    lay->setContentsMargins(24, 24, 24, 24);
    lay->setSpacing(16);

    auto *hdr = new QHBoxLayout();
    auto *title = new QLabel("Security Posture & SSD TBW Telemetry");
    title->setStyleSheet("font-size:20px; font-weight:700;");
    m_statusBadge = new QLabel("Connecting to IPC...");
    m_statusBadge->setStyleSheet(
        "background-color:#1f6feb; color:#fff; padding:5px 12px; border-radius:12px; "
        "font-weight:700;");
    hdr->addWidget(title);
    hdr->addStretch();
    hdr->addWidget(m_statusBadge);
    lay->addLayout(hdr);

    auto *grid = new QGridLayout();
    grid->setSpacing(14);

    auto makeCard = [&](const QString &heading, QLabel **valLabel) {
        auto *box = new QGroupBox(heading);
        auto *bl = new QVBoxLayout(box);
        *valLabel = new QLabel("Loading...");
        (*valLabel)->setWordWrap(true);
        (*valLabel)->setStyleSheet("font-size:14px; color:#e6edf3; font-weight:600;");
        bl->addWidget(*valLabel);
        return box;
    };

    grid->addWidget(makeCard("Engine && Ruleset", &m_engineVal), 0, 0);
    grid->addWidget(makeCard("Kernel && Platform Hooks", &m_hooksVal), 0, 1);
    grid->addWidget(makeCard("Signature && Agentic Feed", &m_updateVal), 1, 0);
    grid->addWidget(makeCard("Scan && Alert Counters", &m_statsSummary), 1, 1);
    lay->addLayout(grid);

    auto *tbwBox = new QGroupBox("SSD Endurance / TBW Operation Consumption");
    auto *tbwLay = new QVBoxLayout(tbwBox);
    m_tbwDriveVal = new QLabel("Storage Target: probing...");
    m_tbwDriveVal->setStyleSheet("font-weight:700; color:#79c0ff;");
    m_tbwMetricsVal = new QLabel("Read: 0 MiB (0 TBW wear) | Write: 0 MiB | Consumed: 0.000000 TBW");
    m_tbwWearBar = new QProgressBar();
    m_tbwWearBar->setRange(0, 10000);
    m_tbwWearBar->setValue(0);
    m_tbwWearBar->setFormat("Session TBW Budget / Rated Wear: %p%");
    tbwLay->addWidget(m_tbwDriveVal);
    tbwLay->addWidget(m_tbwMetricsVal);
    tbwLay->addWidget(m_tbwWearBar);
    lay->addWidget(tbwBox);

    auto *actions = new QHBoxLayout();
    auto *quickBtn = new QPushButton("Run Quick Scan");
    quickBtn->setObjectName("primaryBtn");
    auto *appsBtn = new QPushButton("Scan Installed Apps");
    auto *updBtn = new QPushButton("Update Signatures Now");
    connect(quickBtn, &QPushButton::clicked, this, [this]() {
        m_navList->setCurrentRow(1);
        startScanMode("quick");
    });
    connect(appsBtn, &QPushButton::clicked, this, [this]() {
        m_navList->setCurrentRow(1);
        startScanMode("apps");
    });
    connect(updBtn, &QPushButton::clicked, this, &MainWindow::runUpdater);
    actions->addWidget(quickBtn);
    actions->addWidget(appsBtn);
    actions->addWidget(updBtn);
    actions->addStretch();
    lay->addLayout(actions);
    lay->addStretch();
    return page;
}

QWidget *MainWindow::buildScansPage() {
    auto *page = new QWidget();
    auto *lay = new QVBoxLayout(page);
    lay->setContentsMargins(24, 24, 24, 24);
    lay->setSpacing(16);

    auto *title = new QLabel("System & Installed Application Scans");
    title->setStyleSheet("font-size:20px; font-weight:700;");
    lay->addWidget(title);

    auto *btnRow = new QHBoxLayout();
    m_btnQuickScan = new QPushButton("Quick Threat Scan");
    m_btnQuickScan->setObjectName("primaryBtn");
    m_btnAppScan = new QPushButton("Installed Apps && Integrity (--scan-apps)");
    m_btnFullScan = new QPushButton("Full System Scan (--scan-full)");
    m_btnCancelScan = new QPushButton("Cancel Scan");
    m_btnCancelScan->setObjectName("dangerBtn");

    connect(m_btnQuickScan, &QPushButton::clicked, this, [this]() { startScanMode("quick"); });
    connect(m_btnAppScan, &QPushButton::clicked, this, [this]() { startScanMode("apps"); });
    connect(m_btnFullScan, &QPushButton::clicked, this, [this]() { startScanMode("full"); });
    connect(m_btnCancelScan, &QPushButton::clicked, this, &MainWindow::cancelScan);

    btnRow->addWidget(m_btnQuickScan);
    btnRow->addWidget(m_btnAppScan);
    btnRow->addWidget(m_btnFullScan);
    btnRow->addWidget(m_btnCancelScan);
    lay->addLayout(btnRow);

    auto *progBox = new QGroupBox("Live Scan Execution");
    auto *pLay = new QVBoxLayout(progBox);
    m_scanStatusLabel = new QLabel("Idle — select a scan mode above.");
    m_scanProgress = new QProgressBar();
    m_scanProgress->setRange(0, 100);
    m_scanProgress->setValue(0);
    pLay->addWidget(m_scanStatusLabel);
    pLay->addWidget(m_scanProgress);
    lay->addWidget(progBox);

    auto *note = new QLabel(
        "• Quick Scan inspects startup entries, /tmp, /dev/shm, /usr/local/bin, MCP/agentic "
        "harnesses, and live processes.\n"
        "• Installed Apps Scan enumerates dpkg/rpm/pacman/flatpak/snap (Linux), "
        "Uninstall/Winget (Windows), and /Applications (macOS).\n"
        "• Full System Scan runs multi-threaded ClamAV + YARA scanning while metering SSD TBW "
        "consumption.");
    note->setStyleSheet("color:#8b949e; line-height:1.4;");
    lay->addWidget(note);
    lay->addStretch();
    return page;
}

QWidget *MainWindow::buildAlertsQuarantinePage() {
    auto *page = new QWidget();
    auto *lay = new QVBoxLayout(page);
    lay->setContentsMargins(24, 24, 24, 24);
    lay->setSpacing(14);

    auto *title = new QLabel("Real-Time Alerts & Quarantine Vault");
    title->setStyleSheet("font-size:20px; font-weight:700;");
    lay->addWidget(title);

    m_alertsTable = new QTableWidget(0, 4);
    m_alertsTable->setHorizontalHeaderLabels({"Level", "Code", "Subject", "Detail"});
    m_alertsTable->horizontalHeader()->setStretchLastSection(true);
    lay->addWidget(new QLabel("Recent Security Findings & Kernel Events:"));
    lay->addWidget(m_alertsTable, 1);

    lay->addWidget(new QLabel("Quarantine Vault (Encrypted/XOR-Sealed & Non-Executable):"));
    m_quarantineTable = new QTableWidget(0, 4);
    m_quarantineTable->setHorizontalHeaderLabels({"ID", "Original Path", "Rule", "SHA-256"});
    m_quarantineTable->horizontalHeader()->setStretchLastSection(true);
    m_quarantineTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    lay->addWidget(m_quarantineTable, 1);

    auto *qBtns = new QHBoxLayout();
    auto *refBtn = new QPushButton("Refresh Vault");
    auto *resBtn = new QPushButton("Restore Selected");
    resBtn->setObjectName("primaryBtn");
    auto *delBtn = new QPushButton("Delete Permanently");
    delBtn->setObjectName("dangerBtn");
    connect(refBtn, &QPushButton::clicked, this, &MainWindow::refreshQuarantine);
    connect(resBtn, &QPushButton::clicked, this, &MainWindow::restoreSelectedQuarantine);
    connect(delBtn, &QPushButton::clicked, this, &MainWindow::deleteSelectedQuarantine);
    qBtns->addWidget(refBtn);
    qBtns->addWidget(resBtn);
    qBtns->addWidget(delBtn);
    qBtns->addStretch();
    lay->addLayout(qBtns);
    return page;
}

QWidget *MainWindow::buildUpdaterSettingsPage() {
    auto *page = new QWidget();
    auto *lay = new QVBoxLayout(page);
    lay->setContentsMargins(24, 24, 24, 24);
    lay->setSpacing(16);

    auto *title = new QLabel("Signature Updater & Agentic Protection Settings");
    title->setStyleSheet("font-size:20px; font-weight:700;");
    lay->addWidget(title);

    auto *updBox = new QGroupBox("kaal-updater (HTTPS + Ed25519 + SHA-256 Atomic Swap)");
    auto *uLay = new QVBoxLayout(updBox);
    m_updaterResultLabel = new QLabel("Ready to check ClamAV, YARA, and Agentic/Spyware IOC feeds.");
    auto *updBtn = new QPushButton("Check && Update Feeds Now");
    updBtn->setObjectName("primaryBtn");
    connect(updBtn, &QPushButton::clicked, this, &MainWindow::runUpdater);
    uLay->addWidget(m_updaterResultLabel);
    uLay->addWidget(updBtn, 0, Qt::AlignLeft);
    lay->addWidget(updBox);

    auto *setBox = new QGroupBox("Protection Policy");
    auto *sLay = new QVBoxLayout(setBox);
    m_chkQuarantineOnMatch =
        new QCheckBox("Opt-in Auto-Quarantine on Confirmed Malware / Agentic Dropper Match");
    auto *intRow = new QHBoxLayout();
    intRow->addWidget(new QLabel("Signature Refresh Interval (hours):"));
    m_spinUpdateHours = new QSpinBox();
    m_spinUpdateHours->setRange(1, 24);
    m_spinUpdateHours->setValue(4);
    intRow->addWidget(m_spinUpdateHours);
    intRow->addStretch();
    auto *saveBtn = new QPushButton("Apply Settings");
    connect(saveBtn, &QPushButton::clicked, this, &MainWindow::saveSettings);
    sLay->addWidget(m_chkQuarantineOnMatch);
    sLay->addLayout(intRow);
    sLay->addWidget(saveBtn, 0, Qt::AlignLeft);
    lay->addWidget(setBox);
    lay->addStretch();
    return page;
}

void MainWindow::refreshStatus() {
    QJsonObject resp = m_ipc.callSync("status.get", {}, 2500);
    if (!resp["ok"].toBool()) {
        m_statusBadge->setText("IPC Offline");
        m_statusBadge->setStyleSheet(
            "background-color:#b62324; color:#fff; padding:5px 12px; border-radius:12px; "
            "font-weight:700;");
        return;
    }
    QJsonObject res = resp["result"].toObject();
    bool scanning = res["scan_running"].toBool();
    m_statusBadge->setText(scanning ? "Scanning (" + res["scan_mode"].toString() + ")"
                                    : "Protected • Daemon Online");
    m_statusBadge->setStyleSheet(
        QString("background-color:%1; color:#fff; padding:5px 12px; border-radius:12px; "
                "font-weight:700;")
            .arg(scanning ? "#1f6feb" : "#238636"));

    m_engineVal->setText(QString("KAALCLAMAV v%1\nYARA: %2\nAuto-Quarantine: %3")
                             .arg(res["version"].toString())
                             .arg(res["yara_backend"].toString())
                             .arg(res["quarantine_on_match"].toBool() ? "Opted-In" : "Report-Only"));
    m_hooksVal->setText(QString("Backend: %1\nfanotify: %2 | eBPF: %3 | Privileged: %4")
                            .arg(res["hooks"].toString())
                            .arg(res["fanotify"].toBool() ? "Active" : "Fallback")
                            .arg(res["ebpf"].toBool() ? "Active" : "Fallback")
                            .arg(res["privileged"].toBool() ? "Yes" : "User"));
    qint64 updTs = res["last_update_unix"].toInteger();
    QString updTime = updTs > 0
                          ? QDateTime::fromSecsSinceEpoch(updTs).toString("yyyy-MM-dd hh:mm:ss")
                          : "Seeded / Local Rules";
    m_updateVal->setText(
        QString("Last Update: %1\nStatus: %2").arg(updTime, res["last_update_status"].toString()));
    m_statsSummary->setText(QString("Files Scanned: %1\nMalware Alerts: %2 | Review: %3\nGaps: %4 | Quarantined: %5")
                                .arg(res["files_scanned"].toInteger())
                                .arg(res["malware_matches"].toInteger())
                                .arg(res["review_findings"].toInteger())
                                .arg(res["gaps"].toInteger())
                                .arg(res["quarantined"].toInteger()));

    QJsonObject tbw = res["tbw"].toObject();
    double readMiB = static_cast<double>(tbw["read_bytes"].toInteger()) / (1024.0 * 1024.0);
    double writeMiB = static_cast<double>(tbw["write_bytes"].toInteger()) / (1024.0 * 1024.0);
    double nandMiB =
        static_cast<double>(tbw["estimated_nand_bytes"].toInteger()) / (1024.0 * 1024.0);
    double tbwConsumed = tbw["tbw_consumed"].toDouble();
    double pct = tbw["rated_tbw_pct"].toDouble();
    m_tbwDriveVal->setText(QString("Detected Drive: %1 (%2)")
                               .arg(tbw["drive_label"].toString(), tbw["device_name"].toString()));
    m_tbwMetricsVal->setText(
        QString("Read: %1 MiB (0 TBW wear)  |  Write: %2 MiB  |  Est. NAND: %3 MiB  |  "
                "Consumed: %4 TBW (%5% of rated)")
            .arg(readMiB, 0, 'f', 2)
            .arg(writeMiB, 0, 'f', 3)
            .arg(nandMiB, 0, 'f', 3)
            .arg(tbwConsumed, 0, 'f', 9)
            .arg(pct, 0, 'f', 7));
    m_tbwWearBar->setValue(qMin(10000, static_cast<int>(pct * 1000.0)));

    if (scanning) {
        m_scanProgress->setRange(0, 0);
        m_scanStatusLabel->setText(
            QString("Running %1 scan... (%2 files scanned)")
                .arg(res["scan_mode"].toString())
                .arg(res["files_scanned"].toInteger()));
    } else {
        m_scanProgress->setRange(0, 100);
        m_scanProgress->setValue(100);
        m_scanStatusLabel->setText(
            QString("Completed / Idle — %1 files scanned, %2 malware alerts, %3 review findings.")
                .arg(res["files_scanned"].toInteger())
                .arg(res["malware_matches"].toInteger())
                .arg(res["review_findings"].toInteger()));
    }

    QJsonObject aresp = m_ipc.callSync("alerts.list", {}, 800);
    if (aresp["ok"].toBool()) {
        QJsonArray arr = aresp["alerts"].toArray();
        m_alertsTable->setRowCount(arr.size());
        for (int i = 0; i < arr.size(); ++i) {
            QJsonObject it = arr[i].toObject();
            m_alertsTable->setItem(i, 0, new QTableWidgetItem(it["level"].toString()));
            m_alertsTable->setItem(i, 1, new QTableWidgetItem(it["code"].toString()));
            m_alertsTable->setItem(i, 2, new QTableWidgetItem(it["subject"].toString()));
            m_alertsTable->setItem(i, 3, new QTableWidgetItem(it["detail"].toString()));
        }
    }
}

void MainWindow::startScanMode(const QString &mode) {
    QJsonObject r = m_ipc.callSync("scan.start", QJsonObject{{"mode", mode}}, 1500);
    if (!r["ok"].toBool()) {
        m_scanStatusLabel->setText("Scan start status: " + r["error"].toString());
    } else {
        m_scanStatusLabel->setText("Started " + mode + " scan...");
    }
    refreshStatus();
}

void MainWindow::cancelScan() {
    m_ipc.callSync("scan.cancel", {}, 1000);
    refreshStatus();
}

void MainWindow::runUpdater() {
    m_updaterResultLabel->setText("Checking HTTPS signed feed manifest...");
    QJsonObject r = m_ipc.callSync("updater.run", {}, 5000);
    m_updaterResultLabel->setText(
        r["ok"].toBool() ? "Update succeeded (Ed25519 + SHA-256 verified)."
                         : "Updater status: " + r["status"].toString());
    refreshStatus();
}

void MainWindow::refreshQuarantine() {
    QJsonObject r = m_ipc.callSync("quarantine.list", {}, 1500);
    if (!r["ok"].toBool())
        return;
    QJsonArray arr = r["entries"].toArray();
    m_quarantineTable->setRowCount(arr.size());
    for (int i = 0; i < arr.size(); ++i) {
        QJsonObject e = arr[i].toObject();
        m_quarantineTable->setItem(i, 0, new QTableWidgetItem(e["id"].toString()));
        m_quarantineTable->setItem(i, 1, new QTableWidgetItem(e["original_path"].toString()));
        m_quarantineTable->setItem(i, 2, new QTableWidgetItem(e["rule"].toString()));
        m_quarantineTable->setItem(i, 3, new QTableWidgetItem(e["sha256"].toString()));
    }
}

void MainWindow::restoreSelectedQuarantine() {
    int row = m_quarantineTable->currentRow();
    if (row < 0)
        return;
    QString id = m_quarantineTable->item(row, 0)->text();
    m_ipc.callSync("quarantine.restore", QJsonObject{{"quarantine_id", id}}, 2000);
    refreshQuarantine();
}

void MainWindow::deleteSelectedQuarantine() {
    int row = m_quarantineTable->currentRow();
    if (row < 0)
        return;
    QString id = m_quarantineTable->item(row, 0)->text();
    m_ipc.callSync("quarantine.delete", QJsonObject{{"quarantine_id", id}}, 2000);
    refreshQuarantine();
}

void MainWindow::saveSettings() {
    QJsonObject params{{"quarantine_on_match", m_chkQuarantineOnMatch->isChecked()},
                       {"update_interval", m_spinUpdateHours->value() * 3600}};
    m_ipc.callSync("config.set", params, 1000);
    refreshStatus();
}

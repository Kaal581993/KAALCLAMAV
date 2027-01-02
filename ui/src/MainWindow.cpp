#include "MainWindow.h"
#include <QApplication>
#include <QClipboard>
#include <QCoreApplication>
#include <QDateTime>
#include <QDesktopServices>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QFrame>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMessageBox>
#include <QSaveFile>
#include <QShortcut>
#include <QStandardPaths>
#include <QUrl>
#include <QVBoxLayout>

#ifdef Q_OS_UNIX
#include <unistd.h>
#endif

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent) {
    setWindowTitle("KAAL Security Agent");
    resize(1180, 760);
    applyDarkTheme();
    setupUi();

    connect(&m_ipc, &IpcClient::alertReceived, this, [this](const QJsonObject &evt) {
        appendLog(QString("[%1] %2: %3 — %4")
                      .arg(evt["level"].toString(), evt["code"].toString(),
                           evt["subject"].toString(), evt["detail"].toString()));
        refreshStatus();
    });
    connect(&m_pollTimer, &QTimer::timeout, this, &MainWindow::refreshStatus);
    m_pollTimer.start(1500);

    m_ipc.ensureDaemonRunning();
    appendLog("KAAL Security Agent UI initialized; connected to local daemon IPC.");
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
        QLineEdit, QPlainTextEdit {
            background-color: #0d1117;
            border: 1px solid #30363d;
            border-radius: 6px;
            padding: 6px 8px;
            color: #e6edf3;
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
            height: 22px;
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

void MainWindow::appendLog(const QString &line) {
    QString stamped =
        QString("%1  %2").arg(QDateTime::currentDateTime().toString("hh:mm:ss"), line.trimmed());
    m_sessionLogs.append(stamped);
    while (m_sessionLogs.size() > 500)
        m_sessionLogs.removeFirst();
    if (m_logView)
        m_logView->appendPlainText(stamped);
}

QString MainWindow::findUpdaterBinary() const {
    QString appDir = QCoreApplication::applicationDirPath();
    QStringList candidates = {
        appDir + "/kaal-updater",
        appDir + "/../kaal-updater",
        QDir::currentPath() + "/build/kaal-updater",
        QDir::currentPath() + "/kaal-updater",
        QStandardPaths::findExecutable("kaal-updater"),
    };
    for (const QString &c : candidates) {
        if (!c.isEmpty() && QFileInfo::exists(c) && QFileInfo(c).isExecutable())
            return c;
    }
    return QString();
}

QString MainWindow::defaultStateDir() const {
#ifdef Q_OS_UNIX
    if (geteuid() == 0)
        return QStringLiteral("/var/lib/kaalclam");
#endif
    return QDir::homePath() + QStringLiteral("/.local/share/kaalclam");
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
    auto *brand = new QLabel("KAAL Security Agent\nKernel & Agentic Shield", brandBox);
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
    m_tbwMetricsVal->setWordWrap(true);
    m_tbwWearBar = new QProgressBar();
    m_tbwWearBar->setRange(0, 10000);
    m_tbwWearBar->setValue(0);
    m_tbwWearBar->setFormat("Rated TBW Wear: %p%");
    tbwLay->addWidget(m_tbwDriveVal);
    tbwLay->addWidget(m_tbwMetricsVal);
    tbwLay->addWidget(m_tbwWearBar);
    lay->addWidget(tbwBox);

    auto *actions = new QHBoxLayout();
    auto *quickBtn = new QPushButton("Run Quick Scan");
    quickBtn->setObjectName("primaryBtn");
    auto *appsBtn = new QPushButton("Scan Installed Apps");
    auto *updBtn = new QPushButton("Update Signatures Now");
    auto *logsBtn = new QPushButton("Send Logs...");
    connect(quickBtn, &QPushButton::clicked, this, [this]() {
        m_navList->setCurrentRow(1);
        startScanMode("quick");
    });
    connect(appsBtn, &QPushButton::clicked, this, [this]() {
        m_navList->setCurrentRow(1);
        startScanMode("apps");
    });
    connect(updBtn, &QPushButton::clicked, this, &MainWindow::runUpdater);
    connect(logsBtn, &QPushButton::clicked, this, &MainWindow::openSendLogsDialog);
    actions->addWidget(quickBtn);
    actions->addWidget(appsBtn);
    actions->addWidget(updBtn);
    actions->addWidget(logsBtn);
    actions->addStretch();
    lay->addLayout(actions);
    lay->addStretch();
    return page;
}

QWidget *MainWindow::buildScansPage() {
    auto *page = new QWidget();
    auto *lay = new QVBoxLayout(page);
    lay->setContentsMargins(24, 24, 24, 24);
    lay->setSpacing(14);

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
    m_scanStatusLabel = new QLabel("Ready — select a scan mode above.");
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
        "Uninstall registry (Windows), and /Applications (macOS).\n"
        "• Full System Scan runs multi-threaded ClamAV + YARA scanning while metering SSD TBW "
        "consumption.");
    note->setWordWrap(true);
    note->setStyleSheet("color:#8b949e; line-height:1.4;");
    lay->addWidget(note);

    auto *logHdr = new QHBoxLayout();
    logHdr->addWidget(new QLabel("Live Activity & Updater Log:"));
    logHdr->addStretch();
    auto *sendLogsBtn = new QPushButton("Send / Export Logs...");
    connect(sendLogsBtn, &QPushButton::clicked, this, &MainWindow::openSendLogsDialog);
    logHdr->addWidget(sendLogsBtn);
    lay->addLayout(logHdr);

    m_logView = new QPlainTextEdit();
    m_logView->setReadOnly(true);
    m_logView->setStyleSheet("font-family: monospace; font-size: 12px;");
    lay->addWidget(m_logView, 1);
    return page;
}

QWidget *MainWindow::buildAlertsQuarantinePage() {
    auto *page = new QWidget();
    auto *lay = new QVBoxLayout(page);
    lay->setContentsMargins(24, 24, 24, 24);
    lay->setSpacing(12);

    auto *title = new QLabel("Real-Time Alerts & Quarantine Vault");
    title->setStyleSheet("font-size:20px; font-weight:700;");
    lay->addWidget(title);

    lay->addWidget(new QLabel("Security Alerts & Reviews (separate from permission limits):"));
    m_alertsTable = new QTableWidget(0, 4);
    m_alertsTable->setHorizontalHeaderLabels({"Severity", "Plain Summary", "Target", "Recommended Action"});
    m_alertsTable->horizontalHeader()->setStretchLastSection(true);
    m_alertsTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_alertsTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_alertsTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_alertsTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_alertsTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_alertsTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    connect(m_alertsTable, &QTableWidget::currentCellChanged, this,
            [this](int, int, int, int) { updateSelectedAlertExplanation(); });
    auto *delAlertShortcut =
        new QShortcut(QKeySequence::Delete, m_alertsTable, nullptr, nullptr,
                      Qt::WidgetWithChildrenShortcut);
    connect(delAlertShortcut, &QShortcut::activated, this, &MainWindow::dismissSelectedAlert);
    lay->addWidget(m_alertsTable, 2);

    auto *explainBox = new QGroupBox("Plain-English Details for Selected Alert");
    auto *expLay = new QVBoxLayout(explainBox);
    m_alertExplainTitle = new QLabel("Select an alert above to see what it means and what to do.");
    m_alertExplainTitle->setStyleSheet("font-weight:700; color:#79c0ff;");
    m_alertExplainTitle->setWordWrap(true);
    m_alertExplainBody = new QLabel("");
    m_alertExplainBody->setStyleSheet("color:#c9d1d9; line-height:1.4;");
    m_alertExplainBody->setWordWrap(true);
    expLay->addWidget(m_alertExplainTitle);
    expLay->addWidget(m_alertExplainBody);
    lay->addWidget(explainBox);

    auto *aBtns = new QHBoxLayout();
    auto *dismissBtn = new QPushButton("Dismiss Selected Alert");
    auto *clearBtn = new QPushButton("Clear All Alerts");
    auto *exportBtn = new QPushButton("Send Logs...");
    connect(dismissBtn, &QPushButton::clicked, this, &MainWindow::dismissSelectedAlert);
    connect(clearBtn, &QPushButton::clicked, this, &MainWindow::clearAllAlerts);
    connect(exportBtn, &QPushButton::clicked, this, &MainWindow::openSendLogsDialog);
    aBtns->addWidget(dismissBtn);
    aBtns->addWidget(clearBtn);
    aBtns->addWidget(exportBtn);
    aBtns->addStretch();
    lay->addLayout(aBtns);

    auto *covHdr = new QHBoxLayout();
    covHdr->addWidget(new QLabel("Coverage & Permission Limits (informational — not threats):"));
    covHdr->addStretch();
    auto *clearCovBtn = new QPushButton("Clear Coverage Notes");
    connect(clearCovBtn, &QPushButton::clicked, this, &MainWindow::clearCoverageGaps);
    covHdr->addWidget(clearCovBtn);
    lay->addLayout(covHdr);
    m_coverageTable = new QTableWidget(0, 3);
    m_coverageTable->setHorizontalHeaderLabels({"Note", "Target", "Why It Appeared"});
    m_coverageTable->horizontalHeader()->setStretchLastSection(true);
    m_coverageTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_coverageTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    m_coverageTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_coverageTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_coverageTable->setMaximumHeight(130);
    lay->addWidget(m_coverageTable, 1);

    lay->addWidget(new QLabel("Quarantine Vault (XOR-Sealed & Non-Executable; Opt-In):"));
    m_quarantineTable = new QTableWidget(0, 4);
    m_quarantineTable->setHorizontalHeaderLabels({"ID", "Original Path", "Rule", "SHA-256"});
    m_quarantineTable->horizontalHeader()->setStretchLastSection(true);
    m_quarantineTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_quarantineTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_quarantineTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    auto *delQShortcut =
        new QShortcut(QKeySequence::Delete, m_quarantineTable, nullptr, nullptr,
                      Qt::WidgetWithChildrenShortcut);
    connect(delQShortcut, &QShortcut::activated, this, &MainWindow::deleteSelectedQuarantine);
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

    auto *updBox = new QGroupBox("kaal-updater (freshclam + Optional Ed25519 HTTPS Feed)");
    auto *uLay = new QVBoxLayout(updBox);
    m_updaterResultLabel = new QLabel(
        "Official ClamAV signatures update via freshclam (user-local config supported).");
    m_updaterResultLabel->setWordWrap(true);
    auto *updForm = new QFormLayout();
    m_editManifestUrl = new QLineEdit();
    m_editManifestUrl->setPlaceholderText("Optional: https://your-host/feeds/manifest.json");
    m_editPubkeyHex = new QLineEdit();
    m_editPubkeyHex->setPlaceholderText("Optional: 64-char Ed25519 public key hex");
    updForm->addRow("Custom HTTPS Feed URL:", m_editManifestUrl);
    updForm->addRow("Ed25519 Public Key:", m_editPubkeyHex);
    uLay->addLayout(updForm);
    uLay->addWidget(m_updaterResultLabel);

    auto *uBtns = new QHBoxLayout();
    auto *updBtn = new QPushButton("Check && Update Feeds Now");
    updBtn->setObjectName("primaryBtn");
    auto *logsBtn = new QPushButton("Send / Export Logs...");
    connect(updBtn, &QPushButton::clicked, this, &MainWindow::runUpdater);
    connect(logsBtn, &QPushButton::clicked, this, &MainWindow::openSendLogsDialog);
    uBtns->addWidget(updBtn);
    uBtns->addWidget(logsBtn);
    uBtns->addStretch();
    uLay->addLayout(uBtns);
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
    if (scanning)
        m_scanEverStarted = true;
    m_statusBadge->setText(scanning ? "Scanning (" + res["scan_mode"].toString() + ")"
                                    : "Protected • Daemon Online");
    m_statusBadge->setStyleSheet(
        QString("background-color:%1; color:#fff; padding:5px 12px; border-radius:12px; "
                "font-weight:700;")
            .arg(scanning ? "#1f6feb" : "#238636"));

    m_engineVal->setText(QString("KAAL Security Agent v%1\nYARA: %2\nAuto-Quarantine: %3")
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
                          : "Managed by freshclam";
    QString updStatus = res["last_update_status"].toString();
    if (updStatus.isEmpty() || updStatus == "ready")
        updStatus = "Ready (official ClamAV DBs via freshclam)";
    m_updateVal->setText(QString("Last Update: %1\nStatus: %2").arg(updTime, updStatus));
    m_statsSummary->setText(
        QString("Files Scanned: %1\nMalware Alerts: %2 | Review: %3\nGaps: %4 | Quarantined: %5")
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
        QString("Read: %1 MiB (0 TBW wear)  |  Write: %2 MiB  |  Est. NAND: %3 MiB\n"
                "Consumed: %4 TBW (%5% of rated TBW)")
            .arg(readMiB, 0, 'f', 2)
            .arg(writeMiB, 0, 'f', 3)
            .arg(nandMiB, 0, 'f', 3)
            .arg(tbwConsumed, 0, 'f', 9)
            .arg(pct, 0, 'f', 7));
    m_tbwWearBar->setValue(qMin(10000, static_cast<int>(pct * 1000.0)));

    if (scanning) {
        m_scanProgress->setRange(0, 0);
        m_scanStatusLabel->setText(QString("Running %1 scan... (%2 files scanned)")
                                       .arg(res["scan_mode"].toString())
                                       .arg(res["files_scanned"].toInteger()));
    } else if (m_scanEverStarted || res["files_scanned"].toInteger() > 0) {
        m_scanProgress->setRange(0, 100);
        m_scanProgress->setValue(100);
        m_scanStatusLabel->setText(
            QString("Completed / Idle — %1 files scanned, %2 malware alerts, %3 review findings.")
                .arg(res["files_scanned"].toInteger())
                .arg(res["malware_matches"].toInteger())
                .arg(res["review_findings"].toInteger()));
    } else {
        m_scanProgress->setRange(0, 100);
        m_scanProgress->setValue(0);
        m_scanStatusLabel->setText("Ready — select a scan mode above.");
    }

    QJsonObject aresp = m_ipc.callSync("alerts.list", {}, 800);
    if (aresp["ok"].toBool()) {
        QJsonArray arr = aresp["alerts"].toArray();
        QString sig = QString::fromUtf8(QJsonDocument(arr).toJson(QJsonDocument::Compact));
        if (sig != m_lastAlertsSignature) {
            int prevRow = m_alertsTable->currentRow();
            m_lastAlertsSignature = sig;
            m_alertsCache = arr;
            m_alertsTable->setRowCount(arr.size());
            for (int i = 0; i < arr.size(); ++i) {
                QJsonObject it = arr[i].toObject();
                QString lvl = it["level"].toString();
                QString sum = it["summary"].toString();
                if (sum.isEmpty())
                    sum = it["code"].toString();
                QString act = it["action"].toString();
                if (act.isEmpty())
                    act = (lvl == "alert") ? "Investigate now" : "Verify provenance";

                auto *lvlItem = new QTableWidgetItem(lvl == "alert" ? "ALERT" : "Review");
                lvlItem->setForeground(lvl == "alert" ? QColor("#ff7b72") : QColor("#d29922"));
                auto *actItem = new QTableWidgetItem(act);
                if (act.contains("Safe to dismiss"))
                    actItem->setForeground(QColor("#3fb950"));
                else if (act.contains("Investigate"))
                    actItem->setForeground(QColor("#ff7b72"));
                else
                    actItem->setForeground(QColor("#d29922"));

                m_alertsTable->setItem(i, 0, lvlItem);
                m_alertsTable->setItem(i, 1, new QTableWidgetItem(sum));
                m_alertsTable->setItem(i, 2, new QTableWidgetItem(it["subject"].toString()));
                m_alertsTable->setItem(i, 3, actItem);
            }
            if (prevRow >= 0 && prevRow < arr.size())
                m_alertsTable->selectRow(prevRow);
            else if (arr.size() > 0)
                m_alertsTable->selectRow(0);
            updateSelectedAlertExplanation();
        }

        QJsonArray gaps = aresp["coverage_gaps"].toArray();
        QString gsig = QString::fromUtf8(QJsonDocument(gaps).toJson(QJsonDocument::Compact));
        if (m_coverageTable && gsig != m_lastGapsSignature) {
            m_lastGapsSignature = gsig;
            m_coverageTable->setRowCount(gaps.size());
            for (int i = 0; i < gaps.size(); ++i) {
                QJsonObject g = gaps[i].toObject();
                QString sum = g["summary"].toString();
                if (sum.isEmpty())
                    sum = g["code"].toString();
                QString why = g["why"].toString();
                if (why.isEmpty())
                    why = g["detail"].toString();
                m_coverageTable->setItem(i, 0, new QTableWidgetItem(sum));
                m_coverageTable->setItem(i, 1, new QTableWidgetItem(g["subject"].toString()));
                m_coverageTable->setItem(i, 2, new QTableWidgetItem(why));
            }
        }
    }
}

void MainWindow::startScanMode(const QString &mode) {
    m_scanEverStarted = true;
    appendLog("Starting scan mode: " + mode);
    QJsonObject r = m_ipc.callSync("scan.start", QJsonObject{{"mode", mode}}, 1500);
    if (!r["ok"].toBool()) {
        QString err = r["error"].toString();
        QString msg = (err == "scan_already_running")
                          ? "A scan is already running — wait for it to finish or click Cancel Scan."
                          : "Scan start status: " + err;
        m_scanStatusLabel->setText(msg);
        appendLog(msg);
    } else {
        m_scanStatusLabel->setText("Started " + mode + " scan...");
        appendLog("Daemon accepted " + mode + " scan.");
    }
    refreshStatus();
}

void MainWindow::cancelScan() {
    appendLog("Cancelling active scan...");
    m_ipc.callSync("scan.cancel", {}, 1000);
    refreshStatus();
}

void MainWindow::runUpdater() {
    if (m_updaterProc && m_updaterProc->state() != QProcess::NotRunning) {
        appendLog("Updater is already running.");
        return;
    }
    QString bin = findUpdaterBinary();
    QString manifestUrl = m_editManifestUrl ? m_editManifestUrl->text().trimmed() : QString();
    QString pubkey = m_editPubkeyHex ? m_editPubkeyHex->text().trimmed() : QString();

    if (bin.isEmpty()) {
        QJsonObject params;
        if (!manifestUrl.isEmpty())
            params["manifest_url"] = manifestUrl;
        if (!pubkey.isEmpty())
            params["pubkey"] = pubkey;
        QJsonObject r = m_ipc.callSync("updater.run", params, 5000);
        QString status = r["status"].toString("kaal-updater binary not found");
        m_updaterResultLabel->setText("Updater status: " + status);
        appendLog("Updater status: " + status);
        refreshStatus();
        return;
    }

    if (!m_updaterProc) {
        m_updaterProc = new QProcess(this);
        m_updaterProc->setProcessChannelMode(QProcess::MergedChannels);
        connect(m_updaterProc, &QProcess::readyReadStandardOutput, this, [this]() {
            QString chunk = QString::fromUtf8(m_updaterProc->readAllStandardOutput());
            m_updaterOutputBuf += chunk;
            for (const QString &ln : chunk.split('\n', Qt::SkipEmptyParts))
                appendLog("[updater] " + ln);
        });
        connect(m_updaterProc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished), this,
                [this](int exitCode, QProcess::ExitStatus) {
                    QString summary =
                        exitCode == 0
                            ? "ClamAV / feed update completed successfully."
                            : QString("Update finished with exit code %1 (check Activity Log).")
                                  .arg(exitCode);
                    m_updaterResultLabel->setText(summary);
                    appendLog("[updater] " + summary);
                    m_ipc.callSync("config.set", QJsonObject{{"last_update_status", summary}},
                                   1000);
                    refreshStatus();
                });
    }

    m_updaterOutputBuf.clear();
    QStringList args = {"--state-dir", defaultStateDir()};
    if (!manifestUrl.isEmpty()) {
        args << "--manifest-url" << manifestUrl;
        if (!pubkey.isEmpty())
            args << "--pubkey" << pubkey;
    }
    m_updaterResultLabel->setText("Running kaal-updater (freshclam + optional signed feed)...");
    appendLog("Launching: " + bin + " " + args.join(' '));
    m_updaterProc->start(bin, args);
}

void MainWindow::openSendLogsDialog() {
    QJsonObject payload;
    QJsonObject ipcResp = m_ipc.callSync("logs.export", {}, 3000);
    if (ipcResp["ok"].toBool()) {
        payload = ipcResp["bundle"].toObject();
    } else {
        payload["version"] = QStringLiteral(KAAL_UI_VERSION);
        payload["ipc_error"] = ipcResp["error"].toString("offline");
        payload["generated_unix"] = QDateTime::currentSecsSinceEpoch();
    }
    QJsonArray uiLogs;
    for (const QString &ln : m_sessionLogs)
        uiLogs.append(ln);
    payload["ui_session_logs"] = uiLogs;

    QByteArray pretty = QJsonDocument(payload).toJson(QJsonDocument::Indented);

    QDialog dlg(this);
    dlg.setWindowTitle("Send / Export Diagnostic Logs");
    dlg.resize(760, 520);
    auto *lay = new QVBoxLayout(&dlg);
    auto *info = new QLabel(
        "Review the diagnostic bundle below. Nothing is uploaded automatically — copy it, save "
        "it as JSON, or attach it to a GitHub issue.");
    info->setWordWrap(true);
    lay->addWidget(info);

    auto *preview = new QPlainTextEdit(&dlg);
    preview->setReadOnly(true);
    preview->setStyleSheet("font-family: monospace; font-size: 12px;");
    preview->setPlainText(QString::fromUtf8(pretty));
    lay->addWidget(preview, 1);

    auto *btns = new QHBoxLayout();
    auto *saveBtn = new QPushButton("Save Log Bundle (.json)");
    saveBtn->setObjectName("primaryBtn");
    auto *copyBtn = new QPushButton("Copy to Clipboard");
    auto *ghBtn = new QPushButton("Open GitHub Issue");
    auto *closeBtn = new QPushButton("Close");
    btns->addWidget(saveBtn);
    btns->addWidget(copyBtn);
    btns->addWidget(ghBtn);
    btns->addStretch();
    btns->addWidget(closeBtn);
    lay->addLayout(btns);

    connect(saveBtn, &QPushButton::clicked, &dlg, [&]() {
        QString defaultName =
            QString("kaal-security-agent-logs-%1.json")
                .arg(QDateTime::currentDateTime().toString("yyyyMMdd-hhmmss"));
        QString path = QFileDialog::getSaveFileName(
            &dlg, "Save KAAL Security Agent Diagnostic Logs",
            QDir::homePath() + "/" + defaultName, "JSON Files (*.json)");
        if (path.isEmpty())
            return;
        QSaveFile f(path);
        if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate) || f.write(pretty) < 0 ||
            !f.commit()) {
            QMessageBox::warning(&dlg, "Save Failed", "Could not write log bundle to:\n" + path);
            return;
        }
        appendLog("Diagnostic logs saved to " + path);
        QMessageBox::information(&dlg, "Logs Saved", "Saved diagnostic bundle to:\n" + path);
    });
    connect(copyBtn, &QPushButton::clicked, &dlg, [&]() {
        QApplication::clipboard()->setText(QString::fromUtf8(pretty));
        QMessageBox::information(&dlg, "Copied", "Diagnostic log bundle copied to clipboard.");
    });
    connect(ghBtn, &QPushButton::clicked, &dlg, [&]() {
        QDesktopServices::openUrl(
            QUrl("https://github.com/Kaal581993/KAAL_SHANI_Security_Agent/issues/new"));
    });
    connect(closeBtn, &QPushButton::clicked, &dlg, &QDialog::accept);
    dlg.exec();
}

void MainWindow::updateSelectedAlertExplanation() {
    if (!m_alertExplainTitle || !m_alertExplainBody)
        return;
    int row = m_alertsTable ? m_alertsTable->currentRow() : -1;
    if (row < 0 || row >= m_alertsCache.size()) {
        m_alertExplainTitle->setText("Select an alert above to see what it means and what to do.");
        m_alertExplainBody->setText("");
        return;
    }
    QJsonObject it = m_alertsCache[row].toObject();
    QString sum = it["summary"].toString(it["code"].toString());
    QString act = it["action"].toString("Verify provenance");
    QString why = it["why"].toString();
    QString det = it["detail"].toString();
    QString code = it["code"].toString();
    m_alertExplainTitle->setText(QString("%1  —  %2").arg(sum, act));
    m_alertExplainBody->setText(
        QString("Why this appeared: %1\nTechnical details (%2): %3").arg(why, code, det));
}

void MainWindow::dismissSelectedAlert() {
    int row = m_alertsTable->currentRow();
    if (row < 0) {
        QMessageBox::information(this, "No Alert Selected",
                                 "Select a row in the Security Alerts & Reviews table first.");
        return;
    }
    QString code = (row < m_alertsCache.size()) ? m_alertsCache[row].toObject()["code"].toString()
                                                : "";
    QJsonObject r = m_ipc.callSync("alerts.dismiss", QJsonObject{{"index", row}}, 1500);
    if (!r["ok"].toBool()) {
        QMessageBox::warning(this, "Dismiss Failed",
                             "Could not dismiss alert: " + r["error"].toString());
        return;
    }
    appendLog("Dismissed alert: " + code);
    m_lastAlertsSignature.clear();
    refreshStatus();
}

void MainWindow::clearCoverageGaps() {
    if (!m_coverageTable || m_coverageTable->rowCount() == 0)
        return;
    QJsonObject r = m_ipc.callSync("coverage.clear", {}, 1500);
    if (!r["ok"].toBool()) {
        QMessageBox::warning(this, "Clear Failed",
                             "Could not clear coverage notes: " + r["error"].toString());
        return;
    }
    m_lastGapsSignature.clear();
    appendLog("Cleared coverage/permission notes.");
    refreshStatus();
}

void MainWindow::clearAllAlerts() {
    if (m_alertsTable->rowCount() == 0)
        return;
    QJsonObject r = m_ipc.callSync("alerts.clear", {}, 1500);
    if (!r["ok"].toBool()) {
        QMessageBox::warning(this, "Clear Failed",
                             "Could not clear alerts: " + r["error"].toString());
        return;
    }
    m_lastAlertsSignature.clear();
    appendLog("Cleared recent alerts list.");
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
    if (row < 0) {
        QMessageBox::information(
            this, "No Quarantine Item Selected",
            "Select an item in the Quarantine Vault table (bottom) to restore.\n"
            "Items in the top table are read-only alerts/findings.");
        return;
    }
    QString id = m_quarantineTable->item(row, 0)->text();
    QJsonObject r =
        m_ipc.callSync("quarantine.restore", QJsonObject{{"quarantine_id", id}}, 2000);
    if (!r["ok"].toBool()) {
        QMessageBox::warning(this, "Restore Failed",
                             "Could not restore " + id + ": " + r["error"].toString());
        return;
    }
    appendLog("Restored quarantine item: " + id);
    refreshQuarantine();
}

void MainWindow::deleteSelectedQuarantine() {
    int row = m_quarantineTable->currentRow();
    if (row < 0) {
        QMessageBox::information(
            this, "No Quarantine Item Selected",
            "Select an item in the Quarantine Vault table (bottom) to delete permanently.\n\n"
            "To remove findings from the top table, use 'Dismiss Selected Alert' or "
            "'Clear All Alerts'.");
        return;
    }
    QString id = m_quarantineTable->item(row, 0)->text();
    QString origPath = m_quarantineTable->item(row, 1)->text();
    auto reply = QMessageBox::question(
        this, "Confirm Permanent Deletion",
        QString("Permanently delete quarantined item %1?\n%2").arg(id, origPath),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (reply != QMessageBox::Yes)
        return;
    QJsonObject r = m_ipc.callSync("quarantine.delete", QJsonObject{{"quarantine_id", id}}, 2000);
    if (!r["ok"].toBool()) {
        QMessageBox::warning(this, "Delete Failed",
                             "Could not delete " + id + ": " + r["error"].toString());
        return;
    }
    appendLog("Permanently deleted quarantine item: " + id);
    refreshQuarantine();
}

void MainWindow::saveSettings() {
    QJsonObject params{{"quarantine_on_match", m_chkQuarantineOnMatch->isChecked()},
                       {"update_interval", m_spinUpdateHours->value() * 3600}};
    QJsonObject r = m_ipc.callSync("config.set", params, 1000);
    QString note = (m_editManifestUrl && !m_editManifestUrl->text().trimmed().isEmpty())
                       ? " (Custom feed URL/key apply directly when running the Updater.)"
                       : "";
    appendLog(r["ok"].toBool() ? "Settings applied." + note
                               : "Settings save failed: " + r["error"].toString());
    refreshStatus();
}

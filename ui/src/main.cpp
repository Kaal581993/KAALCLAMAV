#include "MainWindow.h"
#include <QApplication>
#include <QIcon>

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    app.setApplicationName("kaal-security-agent-ui");
    app.setOrganizationName("KAAL Security Agent");
    app.setDesktopFileName("kaal-security-agent");
    app.setWindowIcon(QIcon(":/icons/kaalclamav.png"));
    app.setStyle("Fusion");
    MainWindow w;
    w.setWindowIcon(QIcon(":/icons/kaalclamav.png"));
    w.show();
    return app.exec();
}

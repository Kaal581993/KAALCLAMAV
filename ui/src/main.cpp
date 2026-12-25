#include "MainWindow.h"
#include <QApplication>
#include <QIcon>

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    app.setApplicationName("kaalclamav-ui");
    app.setOrganizationName("KAALCLAMAV");
    app.setDesktopFileName("kaalclamav");
    app.setWindowIcon(QIcon(":/icons/kaalclamav.png"));
    app.setStyle("Fusion");
    MainWindow w;
    w.setWindowIcon(QIcon(":/icons/kaalclamav.png"));
    w.show();
    return app.exec();
}

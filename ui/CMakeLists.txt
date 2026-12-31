set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)

add_executable(kaalclamav-ui
    src/main.cpp
    src/IpcClient.cpp
    src/IpcClient.h
    src/MainWindow.cpp
    src/MainWindow.h
    resources.qrc
)

target_include_directories(kaalclamav-ui PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_compile_definitions(kaalclamav-ui PRIVATE KAAL_UI_VERSION="${PROJECT_VERSION}")
target_link_libraries(kaalclamav-ui PRIVATE Qt6::Widgets Qt6::Network)
set_target_properties(kaalclamav-ui PROPERTIES OUTPUT_NAME kaal-shani-ui)

install(TARGETS kaalclamav-ui RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
if(UNIX)
    install(CODE "execute_process(COMMAND ${CMAKE_COMMAND} -E create_symlink kaal-shani-ui \"\$ENV{DESTDIR}\${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_BINDIR}/kaalclamav-ui\")")
endif()

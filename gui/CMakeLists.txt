set(CMAKE_AUTOMOC ON)

add_executable(netsentry-gui
  main.cpp
  main_window.cpp
  theme.cpp
  icons.cpp
  capture_worker.cpp
  packet_model.cpp
  hex_view.cpp
  filter_edit.cpp
  pulse_widget.cpp
  welcome_page.cpp
  threat_panel.cpp
  dialogs.cpp
  io_graph.cpp
  help_text.cpp
  overview_panel.cpp
  tour.cpp)
target_link_libraries(netsentry-gui PRIVATE netsentry_core Qt6::Widgets)
target_compile_options(netsentry-gui PRIVATE -Wall -Wextra)
target_compile_definitions(netsentry-gui PRIVATE NETSENTRY_VERSION="${PROJECT_VERSION}")
set_target_properties(netsentry-gui PROPERTIES OUTPUT_NAME netsentry-gui)
install(TARGETS netsentry-gui RUNTIME DESTINATION bin)
install(FILES netsentry-gui.desktop DESTINATION share/applications)

# Practice capture for first-time users (Welcome page and guided tour).
find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND)
  set(NETSENTRY_PRACTICE ${CMAKE_CURRENT_BINARY_DIR}/samples/netsentry-practice.pcapng)
  add_custom_command(
    OUTPUT ${NETSENTRY_PRACTICE}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_CURRENT_BINARY_DIR}/samples
    COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/samples/generate_demo.py -o ${NETSENTRY_PRACTICE}
    DEPENDS ${PROJECT_SOURCE_DIR}/samples/generate_demo.py
    COMMENT "Generating the practice capture"
    VERBATIM)
  add_custom_target(netsentry-practice-capture ALL DEPENDS ${NETSENTRY_PRACTICE})
  add_dependencies(netsentry-gui netsentry-practice-capture)
  install(FILES ${NETSENTRY_PRACTICE} DESTINATION share/netsentry)
else()
  message(STATUS "Python 3 not found: the GUI's practice capture will not be generated")
endif()

# Board config: the presets in config/boards/ for this chip, compiled in by
# scripts/gen_board_presets.py, plus the stored choice in NVS.
#
# The build's default board is AIRPLAY_BOARD, a preset id or the path of a
# JSON file (relative paths are taken from the project directory):
#   idf.py -DAIRPLAY_BOARD=louder-esp32-s3-plus build
#   AIRPLAY_BOARD=boards/mine.json idf.py build
# Left unset, it is the chip's generic preset.

set(board_config_requires nvs_flash esp_hw_support cjson log)

# The requirements scan needs the requirements, not the generated source.
if(CMAKE_BUILD_EARLY_EXPANSION)
    idf_component_register(INCLUDE_DIRS "include"
                           PRIV_REQUIRES ${board_config_requires})
    return()
endif()

set(boards_dir "${PROJECT_DIR}/config/boards")
file(GLOB board_presets CONFIGURE_DEPENDS "${boards_dir}/*.json")

if(NOT DEFINED AIRPLAY_BOARD AND DEFINED ENV{AIRPLAY_BOARD})
    set(AIRPLAY_BOARD "$ENV{AIRPLAY_BOARD}")
endif()
set(AIRPLAY_BOARD "${AIRPLAY_BOARD}" CACHE STRING
    "Default board: a preset id from config/boards, or a JSON file")

set(board_default "${AIRPLAY_BOARD}")
if(board_default MATCHES "\\.json$" AND NOT IS_ABSOLUTE "${board_default}")
    set(board_default "${PROJECT_DIR}/${board_default}")
endif()
if(board_default MATCHES "\\.json$")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
                 "${board_default}")
endif()

set(generated "${CMAKE_CURRENT_BINARY_DIR}/board_presets.c")
idf_build_get_property(python PYTHON)
execute_process(
    COMMAND ${python} "${PROJECT_DIR}/scripts/gen_board_presets.py"
            --chip "${IDF_TARGET}" --boards "${boards_dir}"
            --default "${board_default}" "${generated}"
    RESULT_VARIABLE gen_result
    OUTPUT_VARIABLE gen_output
    ERROR_VARIABLE gen_error)
if(NOT gen_result EQUAL 0)
    message(FATAL_ERROR "Board presets: ${gen_error}")
endif()
string(STRIP "${gen_output}" gen_output)
message(STATUS "${gen_output}")

idf_component_register(
    SRCS "board_config.c" "board_config_json.c" "${generated}"
    INCLUDE_DIRS "include"
    PRIV_REQUIRES ${board_config_requires}
)

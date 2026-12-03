cmake_minimum_required(VERSION 3.16)
# Default profile: development. Production needs -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.production" (burns eFuses, see README).
if(NOT DEFINED SDKCONFIG_DEFAULTS)
  set(SDKCONFIG_DEFAULTS "sdkconfig.defaults;sdkconfig.defaults.development")
endif()
set(PROJECT_VER "0.1.0")
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(pilotflame)

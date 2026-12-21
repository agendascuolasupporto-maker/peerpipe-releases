# Copies core_rust.dll next to the built Windows runner executable.
# Prefers Release DLL for Profile/Release builds and Debug DLL for Debug builds,
# falling back to whichever artifact is available.

set(_selected_dll "")
if(CONFIG STREQUAL "Debug")
  if(EXISTS "${DEBUG_DLL}")
    set(_selected_dll "${DEBUG_DLL}")
  elseif(EXISTS "${RELEASE_DLL}")
    set(_selected_dll "${RELEASE_DLL}")
  endif()
else()
  if(EXISTS "${RELEASE_DLL}")
    set(_selected_dll "${RELEASE_DLL}")
  elseif(EXISTS "${DEBUG_DLL}")
    set(_selected_dll "${DEBUG_DLL}")
  endif()
endif()

if(_selected_dll STREQUAL "")
  message(STATUS "core_rust.dll not found yet (checked ${RELEASE_DLL} and ${DEBUG_DLL})")
else()
  file(MAKE_DIRECTORY "${DEST_DIR}")
  execute_process(
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different "${_selected_dll}" "${DEST_DIR}/core_rust.dll"
    RESULT_VARIABLE _copy_res
  )
  if(NOT _copy_res EQUAL 0)
    message(FATAL_ERROR "Failed to copy ${_selected_dll} to ${DEST_DIR}/core_rust.dll")
  endif()
  message(STATUS "Bundled core_rust.dll from ${_selected_dll} -> ${DEST_DIR}/core_rust.dll")
endif()

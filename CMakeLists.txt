cmake_minimum_required(VERSION 3.16)
project(stackwatch CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(CAPSTONE REQUIRED IMPORTED_TARGET capstone)

add_executable(stackwatch
	src/main.cpp
	src/elf/elf_reader.cpp
	src/tracer/tracer.cpp
	src/analysis/frame_analyzer.cpp
	src/report/overflow_report.cpp
)

target_include_directories(stackwatch PRIVATE
	src
	third_party/ELFIO
)

target_link_libraries(stackwatch PRIVATE PkgConfig::CAPSTONE)
target_compile_options(stackwatch PRIVATE -Wall -Wextra)

enable_testing()

add_executable(elf_reader_tests
	tests/elf_reader_test.cpp
	src/elf/elf_reader.cpp
)
target_include_directories(elf_reader_tests PRIVATE
	src
	third_party/ELFIO
)
target_compile_definitions(elf_reader_tests PRIVATE
	FIXTURES_DIR="${CMAKE_SOURCE_DIR}/tests/fixtures"
)
target_compile_options(elf_reader_tests PRIVATE -Wall -Wextra)

add_test(NAME elf_reader_tests COMMAND elf_reader_tests)

# Tracer tests fork and ptrace, so they only build where ptrace exists.
# Guarded rather than unconditional so `cmake` still configures on a macOS
# host for the ELF-layer work; the real runs happen via
# tools/vm/stackwatch-vm test.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
	add_executable(tracer_tests
		tests/tracer_test.cpp
		src/tracer/tracer.cpp
	)
	# No ELFIO include here: tracer.h pulls in elf_reader.h only for the
	# DangerousCallSite POD, which needs no ELFIO and no elf_reader.cpp.
	target_include_directories(tracer_tests PRIVATE
		src
	)
	target_compile_definitions(tracer_tests PRIVATE
		FIXTURES_DIR="${CMAKE_SOURCE_DIR}/tests/fixtures"
	)
	target_compile_options(tracer_tests PRIVATE -Wall -Wextra)

	add_test(NAME tracer_tests COMMAND tracer_tests)

	# Case D19 (PTRACE_O_EXITKILL) cannot live inside tracer_tests: the
	# process being killed is the tracer, and a case that SIGKILLs the test
	# binary cannot then report its own result. The helper is the thing
	# killed, so the check exercises our Tracer rather than just proving the
	# kernel honours EXITKILL.
	add_executable(tracer_exitkill_helper
		tests/exitkill_helper.cpp
		src/tracer/tracer.cpp
	)
	target_include_directories(tracer_exitkill_helper PRIVATE src)
	target_compile_options(tracer_exitkill_helper PRIVATE -Wall -Wextra)

	add_test(NAME tracer_exitkill
		COMMAND ${CMAKE_SOURCE_DIR}/tools/test/check-exitkill.sh
			$<TARGET_FILE:tracer_exitkill_helper>
			${CMAKE_SOURCE_DIR}/tests/fixtures/target_sleep
	)
	# A missing fixture is a skip, not a failure -- the tracer targets need
	# an x86-64 toolchain and are not built by this project.
	set_tests_properties(tracer_exitkill PROPERTIES SKIP_RETURN_CODE 77)
endif()

.PHONY: build
build:
	cmake -B build -G Ninja -DENABLE_ADDRESS_SANITIZER:BOOL=ON -DCMAKE_BUILD_TYPE=Debug -DCMAKE_EXPORT_COMPILE_COMMANDS:BOOL=ON
	cmake --build build/

#export DESTDIR := $(PWD)/install
export DESTDIR := $(HOME)/co/badsec/dyno2/external/abcip

.PHONY: install
install:
	cmake --install build

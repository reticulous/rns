# Host-side tests for the stamp arithmetic and searches, and for the HMAC and
# HKDF that µR's link crypto runs on.
#
#   make -C rns/esp-idf/test
#   make -C rns/esp-idf/test clean
#
# No ESP-IDF: Cryptography/Stamps.cpp is plain C++ over its own SHA-256, and the
# vendored donna sources need only the two backends stubs/ supplies (SHA-512 is
# never reached by the key walk; the RNG is never reached at all). The expected
# values in stamps_test.cpp come from upstream Reticulum's own RNS/Stamps.py, so
# a pass means byte-for-byte agreement with stock nodes, not with ourselves.
MR       := ../components/microreticulum/src

CC       ?= gcc
CXX      ?= g++
DEFS     := -DED25519_CUSTOMHASH -DED25519_CUSTOMRANDOM -DED25519_FORCE_32BIT -DED25519_NO_INLINE_ASM
CFLAGS   ?= -O2 -g -Istubs -I$(MR)/donna $(DEFS) -Wno-unused-function -Wno-stringop-overread
CXXFLAGS ?= -std=c++17 -Wall -Wextra -O2 -g -Istubs -I$(MR)

all: run

ed25519.o: $(MR)/donna/ed25519.c $(MR)/donna/ed25519.h
	$(CC) $(CFLAGS) -c -o $@ $<

x25519.o: $(MR)/donna/x25519.c $(MR)/donna/x25519.h
	$(CC) $(CFLAGS) -c -o $@ $<

stamps_test: stamps_test.cpp $(MR)/Cryptography/Stamps.cpp $(MR)/Cryptography/Stamps.h ed25519.o x25519.o
	$(CXX) $(CXXFLAGS) -o $@ stamps_test.cpp $(MR)/Cryptography/Stamps.cpp ed25519.o x25519.o

# HMAC.h and HKDF.cpp on the system's libcrypto SHA-2 (stubs_md/ puts Mbed TLS's
# md.h over it), checked against RFC 4231 and RFC 5869.
crypto_test: crypto_test.cpp $(MR)/Cryptography/HMAC.h $(MR)/Cryptography/HKDF.cpp $(MR)/Bytes.cpp
	$(CXX) -std=c++17 -Wall -O2 -g -Istubs_md -Istubs -I$(MR) -I$(MR)/../include -o $@ \
	    crypto_test.cpp $(MR)/Bytes.cpp $(MR)/Cryptography/HKDF.cpp -l:libcrypto.so.3

run: stamps_test crypto_test
	./stamps_test
	./crypto_test

clean:
	rm -f stamps_test crypto_test ed25519.o x25519.o

.PHONY: all run clean

# Makefile for Unsynchronized Robustly Anamorphic ElGamal
# Course project: single-file C++ program

CXX      := g++
CXXFLAGS := -std=c++20 -Wall -Wextra -pedantic
SRC      := elgamal.cpp
TARGET   := anamorphic_elgamal

all: build

build: $(TARGET)

$(TARGET): $(SRC)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(SRC)

run: build
	./$(TARGET)

debug: $(SRC)
	$(CXX) $(CXXFLAGS) -g -o $(TARGET) $(SRC)

clean:
	rm -f $(TARGET) $(TARGET).exe *.o

.PHONY: all build run debug clean
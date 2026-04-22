# Makefile for Unsynchronized Robustly Anamorphic ElGamal
# Course project: single-file C++ program

CXX      := g++
CXXFLAGS := -std=c++17 -Wall -Wextra -pedantic
SRC      := elgamal.cpp
TARGET   := anamorphic_elgamal

# Default target
all: build

# Build the executable
build: $(TARGET)

$(TARGET): $(SRC)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(SRC)

# Run the executable
run: build
	./$(TARGET)

# Build with debug symbols
debug: $(SRC)
	$(CXX) $(CXXFLAGS) -g -o $(TARGET) $(SRC)

# Clean build artifacts
clean:
	rm -f $(TARGET) *.o

.PHONY: all build run debug clean

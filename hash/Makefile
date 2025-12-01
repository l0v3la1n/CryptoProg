CXX = g++
CXXFLAGS = -std=c++11 -Wall -I/usr/include/cryptopp
LDFLAGS = -lcryptopp
TARGET = hash
SRC = hash.cpp

all: $(TARGET)

$(TARGET): $(SRC)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(SRC) $(LDFLAGS)

clean:
	rm -f $(TARGET) *.o

.PHONY: all clean

CXX = g++
CXXFLAGS = -std=c++11 -Wall -I/usr/include/cryptopp
LDFLAGS = -lcryptopp
TARGET = cipher
SRC = cipher.cpp

all: $(TARGET)

$(TARGET): $(SRC)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(SRC) $(LDFLAGS)

clean:
	rm -f $(TARGET) *.o *.enc *.dec

.PHONY: all clean

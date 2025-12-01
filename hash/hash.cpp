#include <iostream>
#include <fstream>
#include <string>
#include <cryptopp/sha.h>
#include <cryptopp/sha3.h>
#include <cryptopp/hex.h>
#include <cryptopp/files.h>

using namespace std;
using namespace CryptoPP;

string CalculateSHA256(const string& filename) {
    SHA256 hash;
    string digest;
    FileSource(filename.c_str(), true, 
        new HashFilter(hash,
            new HexEncoder(
                new StringSink(digest)
            )
        )
    );
    return digest;
}

string CalculateSHA3_256(const string& filename) {
    SHA3_256 hash;
    string digest;
    FileSource(filename.c_str(), true,
        new HashFilter(hash,
            new HexEncoder(
                new StringSink(digest)
            )
        )
    );
    return digest;
}

int main(int argc, char* argv[]) {
    if (argc != 3) {
        cerr << "использование: " << argv[0] << " <алгоритм> <файл>" << endl;
        cerr << "доступные алгоритмы: sha256, sha3_256" << endl;
        return 1;
    }

    string algorithm = argv[1];
    string filename = argv[2];

    ifstream file(filename, ios::binary);
    if (!file) {
        cerr << "ошибка: не удалось открыть файл " << filename << endl;
        return 1;
    }
    file.close();

    try {
        string hash_result;
        
        if (algorithm == "sha256") {
            hash_result = CalculateSHA256(filename);
        } else if (algorithm == "sha3_256") {
            hash_result = CalculateSHA3_256(filename);
        } else {
            cerr << "неизвестный алгоритм: " << algorithm << endl;
            cerr << "доступные алгоритмы: sha256, sha3_256" << endl;
            return 1;
        }

        cout << algorithm << "(" << filename << ") = " << hash_result << endl;
        
    } catch (const exception& e) {
        cerr << "ошибка: " << e.what() << endl;
        return 1;
    }

    return 0;
}

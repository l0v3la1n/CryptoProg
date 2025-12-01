#include <iostream>
#include <fstream>
#include <string>
#include <cryptopp/aes.h>
#include <cryptopp/modes.h>
#include <cryptopp/filters.h>
#include <cryptopp/hex.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/sha.h>
#include <cryptopp/osrng.h>

using namespace std;
using namespace CryptoPP;

string BytesToHex(const byte* data, size_t size) {
    string hex;
    HexEncoder encoder(new StringSink(hex));
    encoder.Put(data, size);
    encoder.MessageEnd();
    return hex;
}

void DeriveKeyFromPassword(const string& password, byte* key, size_t keySize, byte* iv) {
    PKCS5_PBKDF2_HMAC<SHA256> pbkdf;
    byte salt[] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    
    pbkdf.DeriveKey(key, keySize, 0, 
                   (byte*)password.data(), password.size(),
                   salt, sizeof(salt), 
                   10000);

    AutoSeededRandomPool rng;
    rng.GenerateBlock(iv, AES::BLOCKSIZE);
}

void EncryptFile(const string& inputFile, const string& outputFile, const string& password) {
    try {
        ifstream inFile(inputFile, ios::binary);
        if (!inFile) {
            throw runtime_error("не удалось открыть входной файл");
        }

        inFile.seekg(0, ios::end);
        streampos fileSize = inFile.tellg();
        inFile.seekg(0, ios::beg);

        string plaintext(static_cast<size_t>(fileSize), 0);
        inFile.read(&plaintext[0], fileSize);
        inFile.close();

        byte key[AES::DEFAULT_KEYLENGTH];
        byte iv[AES::BLOCKSIZE];
        DeriveKeyFromPassword(password, key, sizeof(key), iv);

        CBC_Mode<AES>::Encryption encryptor;
        encryptor.SetKeyWithIV(key, sizeof(key), iv);
        
        string ciphertext;
        StringSource(plaintext, true,
            new StreamTransformationFilter(encryptor,
                new StringSink(ciphertext)
            )
        );

        ofstream outFile(outputFile, ios::binary);
        if (!outFile) {
            throw runtime_error("не удалось создать выходной файл");
        }

        outFile.write((char*)iv, sizeof(iv));
        outFile.write(ciphertext.data(), ciphertext.size());
        outFile.close();
        
        cout << "файл успешно зашифрован: " << outputFile << endl;
        cout << "IV: " << BytesToHex(iv, sizeof(iv)) << endl;
        
    } catch (const exception& e) {
        cerr << "ошибка при шифровании: " << e.what() << endl;
        throw;
    }
}

void DecryptFile(const string& inputFile, const string& outputFile, const string& password) {
    try {
        ifstream inFile(inputFile, ios::binary);
        if (!inFile) {
            throw runtime_error("Не удалось открыть входной файл");
        }
        
        byte iv[AES::BLOCKSIZE];
        inFile.read((char*)iv, sizeof(iv));
        
        inFile.seekg(0, ios::end);
        streampos totalSize = inFile.tellg();
        streampos ciphertextSize = totalSize - streampos(sizeof(iv));
        inFile.seekg(sizeof(iv), ios::beg);

        string ciphertext(static_cast<size_t>(ciphertextSize), 0);
        inFile.read(&ciphertext[0], ciphertextSize);
        inFile.close();

        byte key[AES::DEFAULT_KEYLENGTH];
        byte dummyIv[AES::BLOCKSIZE];
        DeriveKeyFromPassword(password, key, sizeof(key), dummyIv);

        CBC_Mode<AES>::Decryption decryptor;
        decryptor.SetKeyWithIV(key, sizeof(key), iv);
        
        string decryptedtext;
        StringSource(ciphertext, true,
            new StreamTransformationFilter(decryptor,
                new StringSink(decryptedtext)
            )
        );

        ofstream outFile(outputFile, ios::binary);
        if (!outFile) {
            throw runtime_error("Не удалось создать выходной файл");
        }
        
        outFile.write(decryptedtext.data(), decryptedtext.size());
        outFile.close();
        
        cout << "файл успешно расшифрован: " << outputFile << endl;
        
    } catch (const exception& e) {
        cerr << "ошибка при дешифровании: " << e.what() << endl;
        throw;
    }
}

int main(int argc, char* argv[]) {
    if (argc != 5) {
        cerr << "использование: " << argv[0] << " <encrypt|decrypt> <входной_файл> <выходной_файл> <пароль>" << endl;
        cerr << "пример шифрования: " << argv[0] << " encrypt input.txt encrypted.bin mypassword" << endl;
        cerr << "пример дешифрования: " << argv[0] << " decrypt encrypted.bin decrypted.txt mypassword" << endl;
        return 1;
    }
    
    string mode = argv[1];
    string inputFile = argv[2];
    string outputFile = argv[3];
    string password = argv[4];
    
    try {
        if (mode == "encrypt") {
            EncryptFile(inputFile, outputFile, password);
        } else if (mode == "decrypt") {
            DecryptFile(inputFile, outputFile, password);
        } else {
            cerr << "неизвестный режим. используйте 'encrypt' или 'decrypt'" << endl;
            return 1;
        }
    } catch (...) {
        return 1;
    }
    
    return 0;
}

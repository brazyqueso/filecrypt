filecrypt: main.cpp crypt.cpp crypt.h
	g++ -O2 -o filecrypt main.cpp crypt.cpp

clean:
	rm -f filecrypt

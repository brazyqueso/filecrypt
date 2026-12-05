# filecrypt

encrypt a file. any file. jpg gif mp3 mp4 mov pdf whatever.

password. optional keyfile if you want it annoying.

## install

```bash
curl -fsSL https://raw.githubusercontent.com/brazyqueso/filecrypt/main/install.sh | sudo bash
filecrypt
```

## menu

```
1 encrypt
2 decrypt
3 console
4 quit
```

type `/rcfc` on a prompt and it dumps you in the console.

```
encrypt /path/to/file
decrypt /path/to/file.fc
help
back
```

windows, if you have g++:

```
g++ -O2 -o filecrypt.exe main.cpp crypt.cpp
```

paths look like `C:\Users\you\Desktop\pic.png`

lose the password and the file is just gone. thats the point.

github.com/brazyqueso/filecrypt

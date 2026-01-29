package main

import (
	"crypto/rand"
	"log"

	"macaroons-practice/server"
)

func main() {
	rootKey := make([]byte, 32)
	if _, err := rand.Read(rootKey); err != nil {
		log.Fatal("generate root key: ", err)
	}

	srv := server.New(":8080", rootKey)
	log.Println("macaroons server listening on", srv.Addr)
	log.Fatal(srv.ListenAndServe())
}

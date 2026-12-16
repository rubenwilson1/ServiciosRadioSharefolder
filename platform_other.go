//go:build !windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
)

func replaceFile(src, dst string) error {
	if err := os.Rename(src, dst); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(dst)); err == nil {
		defer d.Close()
		return d.Sync()
	}
	return nil
}
func ensureLocalPath(string) error { return nil }
func main() {
	fmt.Println("Servicios de Radio Sharefolder: la interfaz se instala en Windows x64. Este sistema solo permite ejecutar las pruebas del motor.")
}

package tundev

import (
	"fmt"

	"github.com/songgao/water"
)

// Device wraps a water.Interface providing typed TUN I/O.
type Device struct {
	iface *water.Interface
	name  string
}

func NewDevice() (*Device, error) {
	ifce, err := water.New(water.Config{
		DeviceType: water.TUN,
	})
	if err != nil {
		return nil, fmt.Errorf("create TUN: %w", err)
	}
	return &Device{iface: ifce, name: ifce.Name()}, nil
}

func (d *Device) Read(buf []byte) (int, error)  { return d.iface.Read(buf) }
func (d *Device) Write(buf []byte) (int, error) { return d.iface.Write(buf) }
func (d *Device) Close() error                  { return d.iface.Close() }
func (d *Device) Name() string                  { return d.name }

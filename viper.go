package viper

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/mitchellh/mapstructure"
	"github.com/spf13/cast"
	"github.com/spf13/pflag"
)

// ConfigMarshalError happens when failing to marshal the metadata.
type ConfigMarshalError struct {
	err error
}

// Error returns the formatted error string.
func (e ConfigMarshalError) Error() string {
	return fmt.Sprintf("Failed to marshal config to string: %s", e.err.Error())
}

var (
	// SupportedExts are universally supported extensions.
	SupportedExts = []string{"json", "toml", "yaml", "yml", "properties", "props", "prop", "hcl", "dotenv", "env", "ini"}

	// SupportedRemoteProviders are universally supported remote providers.
	SupportedRemoteProviders = []string{"etcd", "consul", "firestore"}
)

type Viper struct {
	// Delimiter that separates a list of keys
	// used to access a nested value in the map.
	// Defaults to "."
	keyDelim string

	// A set of paths to look for the config file in
	configPaths []string

	// The name of the config file (without extension)
	configName string

	// The extension of the config file
	configType string

	configFile string
	configTypeExplicit bool

	// A set of remote providers to search for the config file in
	remoteProviders []*defaultRemoteProvider

	// A set of environment variables to search for
	envPrefix string

	// A map of environment variables to search for
	env map[string]string

	// A map of key to default value
	defaults map[string]interface{}

	// A map of key to override value
	overrides map[string]interface{}

	// A map of key to value
	config map[string]interface{}

	// A map of key to value
	// used to store the values of the environment variables
	envMap map[string]interface{}

	// A map of key to value
	// used to store the values of the flags
	flags map[string]FlagValue

	// A map of key to value
	// used to store the values of the remote providers
	remote map[string]interface{}

	// A map of key to value
	// used to store the values of the aliases
	aliases map[string]string

	// A map of key to value
	// used to store the values of the key map
	keyMap map[string]string

	// A map of key to value
	// used to store the values of the key map
	keyMapMutex sync.RWMutex

	// A map of key to value
	// used to store the values of the key map
	keyMapOnce sync.Once

	// A map of key to value
	// used to store the values of the key map
	keyMapChan chan struct{}

	// A map of key to value
	// used to store the values of the key map
	keyMapChanOnce sync.Once

	// A map of key to value
	// used to store the values of the key map
	keyMapChanMutex sync.RWMutex

	// A map of key to value
	// used to store the values of the key map
	keyMapChanClosed bool

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseOnce sync.Once

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseMutex sync.RWMutex

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChan chan struct{}

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanOnce sync.Once

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanMutex sync.RWMutex

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanClosed bool

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseOnce sync.Once

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseMutex sync.RWMutex

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseChan chan struct{}

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseChanOnce sync.Once

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseChanMutex sync.RWMutex

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseChanClosed bool

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseChanCloseOnce sync.Once

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseChanCloseMutex sync.RWMutex

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseChanCloseChan chan struct{}

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseChanCloseChanOnce sync.Once

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseChanCloseChanMutex sync.RWMutex

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseChanCloseChanClosed bool

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseChanCloseChanCloseOnce sync.Once

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseChanCloseChanCloseMutex sync.RWMutex

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseChanCloseChanCloseChan chan struct{}

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseChanCloseChanCloseChanOnce sync.Once

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseChanCloseChanCloseChanMutex sync.RWMutex

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseChanCloseChanCloseChanClosed bool

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseChanCloseChanCloseChanCloseOnce sync.Once

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseChanCloseChanCloseChanCloseMutex sync.RWMutex

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseChanCloseChanCloseChanCloseChan chan struct{}

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseChanCloseChanCloseChanCloseChanOnce sync.Once

	// A map of key to value
	// used to store the values of the key map
	keyMapChanCloseChanCloseChanCloseChanCloseChanCloseChanMutex sync.RWM
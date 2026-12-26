//go:build darwin

package keystore

import (
	"errors"

	"github.com/keybase/go-keychain"
)

// Keychain stores credentials as generic passwords in the login Keychain.
type Keychain struct{}

// Default returns the platform store.
func Default() Store { return Keychain{} }

func query(account string) keychain.Item {
	q := keychain.NewItem()
	q.SetSecClass(keychain.SecClassGenericPassword)
	q.SetService(Service)
	q.SetAccount(account)
	return q
}

func (Keychain) Get(account string) (string, error) {
	q := query(account)
	q.SetMatchLimit(keychain.MatchLimitOne)
	q.SetReturnData(true)
	res, err := keychain.QueryItem(q)
	if err != nil {
		return "", err
	}
	if len(res) == 0 {
		return "", ErrNotFound
	}
	return string(res[0].Data), nil
}

func (Keychain) Set(account, value string) error {
	item := query(account)
	item.SetLabel("EnvDesktop")
	item.SetData([]byte(value))
	item.SetSynchronizable(keychain.SynchronizableNo)
	item.SetAccessible(keychain.AccessibleWhenUnlockedThisDeviceOnly)
	err := keychain.AddItem(item)
	if errors.Is(err, keychain.ErrorDuplicateItem) {
		upd := keychain.NewItem()
		upd.SetData([]byte(value))
		return keychain.UpdateItem(query(account), upd)
	}
	return err
}

func (Keychain) Delete(account string) error {
	err := keychain.DeleteItem(query(account))
	if errors.Is(err, keychain.ErrorItemNotFound) {
		return nil
	}
	return err
}

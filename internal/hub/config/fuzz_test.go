package config

import "testing"

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"public_url":"https://douve.example.com","cookie_domain":"example.com","allowed_emails":["a@b.c"]}`))
	f.Add([]byte(`{"public_url":"http://localhost:8700","listen_port":0}`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := Parse(b)
		if err != nil {
			return
		}
		_, _, _, _ = c.Origin(), c.EffectiveRPID(), c.EffectiveInternalURL(), c.Secure()
	})
}

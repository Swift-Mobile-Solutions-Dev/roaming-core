package httpprovider

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"mime"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
)

// DecodeConfig decodes a JSON or YAML payload into the shared schema. JSON is
// detected from the Content-Type or, failing that, a leading '{'. Decoding is
// strict (unknown fields are errors); validation is left to Store.Update.
func DecodeConfig(body []byte, contentType string) (*config.Config, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, errors.New("httpprovider: empty body")
	}
	if isJSON(trimmed, contentType) && !json.Valid(trimmed) {
		return nil, errors.New("httpprovider: malformed json")
	}
	// JSON is a subset of YAML 1.2, so one strict decoder handles both and
	// shares the yaml field tags of the schema.
	c, err := config.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("httpprovider: decode: %w", err)
	}
	return c, nil
}

func isJSON(body []byte, contentType string) bool {
	if mt, _, err := mime.ParseMediaType(contentType); err == nil {
		if mt == "application/json" || (len(mt) > 5 && mt[len(mt)-5:] == "+json") {
			return true
		}
	}
	return len(body) > 0 && body[0] == '{'
}

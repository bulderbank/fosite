// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package fosite

type AccessRequest struct {
	GrantTypes       Arguments `json:"grantTypes" gorethink:"grantTypes"`
	HandledGrantType Arguments `json:"handledGrantType" gorethink:"handledGrantType"`

	originalRefreshRequestedScopes Arguments
	originalRefreshGrantedScopes   Arguments
	hasOriginalRefreshScopes       bool

	Request
}

func NewAccessRequest(session Session) *AccessRequest {
	r := &AccessRequest{
		GrantTypes:       Arguments{},
		HandledGrantType: Arguments{},
		Request:          *NewRequest(),
	}
	r.Session = session
	return r
}

func (a *AccessRequest) GetGrantTypes() Arguments {
	return a.GrantTypes
}

// SetOriginalRefreshTokenScopes stores the original refresh token's requested and granted scopes.
func (a *AccessRequest) SetOriginalRefreshTokenScopes(requestedScopes, grantedScopes Arguments) {
	a.originalRefreshRequestedScopes = append(Arguments(nil), requestedScopes...)
	a.originalRefreshGrantedScopes = append(Arguments(nil), grantedScopes...)
	a.hasOriginalRefreshScopes = true
}

// SanitizeRefreshTokenRequester returns a sanitized copy with the original refresh token scopes restored.
func (a *AccessRequest) SanitizeRefreshTokenRequester(allowedParameters []string) Requester {
	sanitized := a.Sanitize(allowedParameters)
	if !a.hasOriginalRefreshScopes {
		return sanitized
	}

	req := sanitized.(*Request)
	req.RequestedScope = append(Arguments(nil), a.originalRefreshRequestedScopes...)
	req.GrantedScope = append(Arguments(nil), a.originalRefreshGrantedScopes...)

	return req
}

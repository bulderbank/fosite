// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"time"

	"github.com/ory/x/errorsx"

	"github.com/ory/fosite/storage"

	"github.com/pkg/errors"

	"github.com/ory/fosite"
)

// HandleTokenEndpointRequest implements
// * https://tools.ietf.org/html/rfc6749#section-4.1.3 (everything)
func (c *AuthorizeExplicitGrantHandler) HandleTokenEndpointRequest(ctx context.Context, request fosite.AccessRequester) error {
	if !c.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(errorsx.WithStack(fosite.ErrUnknownRequest))
	}

	if !request.GetClient().GetGrantTypes().Has("authorization_code") {
		return errorsx.WithStack(fosite.ErrUnauthorizedClient.WithHint("The OAuth 2.0 Client is not allowed to use authorization grant \"authorization_code\"."))
	}

	code := request.GetRequestForm().Get("code")
	signature := c.AuthorizeCodeStrategy.AuthorizeCodeSignature(ctx, code)
	authorizeRequest, err := c.CoreStorage.GetAuthorizeCodeSession(ctx, signature, request.GetSession())
	if errors.Is(err, fosite.ErrInvalidatedAuthorizeCode) {
		if authorizeRequest == nil {
			return fosite.ErrServerError.
				WithHint("Misconfigured code lead to an error that prohibited the OAuth 2.0 Framework from processing this request.").
				WithDebug("GetAuthorizeCodeSession must return a value for \"fosite.Requester\" when returning \"ErrInvalidatedAuthorizeCode\".")
		}

		// If an authorize code is used twice, we revoke all refresh and access tokens associated with this request.
		return c.revokeAuthorizeCodeTokens(ctx, authorizeRequest.GetID())
	} else if err != nil && errors.Is(err, fosite.ErrNotFound) {
		return errorsx.WithStack(fosite.ErrInvalidGrant.WithWrap(err).WithDebug(err.Error()))
	} else if err != nil {
		return errorsx.WithStack(fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	// The authorization server MUST verify that the authorization code is valid
	// This needs to happen after store retrieval for the session to be hydrated properly
	if err := c.AuthorizeCodeStrategy.ValidateAuthorizeCode(ctx, request, code); err != nil {
		return errorsx.WithStack(fosite.ErrInvalidGrant.WithWrap(err).WithDebug(err.Error()))
	}

	// Override scopes
	request.SetRequestedScopes(authorizeRequest.GetRequestedScopes())

	// Override audiences
	request.SetRequestedAudience(authorizeRequest.GetRequestedAudience())

	// The authorization server MUST ensure that the authorization code was issued to the authenticated
	// confidential client, or if the client is public, ensure that the
	// code was issued to "client_id" in the request,
	if authorizeRequest.GetClient().GetID() != request.GetClient().GetID() {
		return errorsx.WithStack(fosite.ErrInvalidGrant.WithHint("The OAuth 2.0 Client ID from this request does not match the one from the authorize request."))
	}

	// ensure that the "redirect_uri" parameter is present if the
	// "redirect_uri" parameter was included in the initial authorization
	// request as described in Section 4.1.1, and if included ensure that
	// their values are identical.
	forcedRedirectURI := authorizeRequest.GetRequestForm().Get("redirect_uri")
	if forcedRedirectURI != "" && forcedRedirectURI != request.GetRequestForm().Get("redirect_uri") {
		return errorsx.WithStack(fosite.ErrInvalidGrant.WithHint("The \"redirect_uri\" from this request does not match the one from the authorize request."))
	}

	// Checking of POST client_id skipped, because:
	// If the client type is confidential or the client was issued client
	// credentials (or assigned other authentication requirements), the
	// client MUST authenticate with the authorization server as described
	// in Section 3.2.1.
	request.SetSession(authorizeRequest.GetSession())
	request.SetID(authorizeRequest.GetID())

	atLifespan := fosite.GetEffectiveLifespan(request.GetClient(), fosite.GrantTypeAuthorizationCode, fosite.AccessToken, c.Config.GetAccessTokenLifespan(ctx))
	request.GetSession().SetExpiresAt(fosite.AccessToken, time.Now().UTC().Add(atLifespan).Round(time.Second))

	rtLifespan := fosite.GetEffectiveLifespan(request.GetClient(), fosite.GrantTypeAuthorizationCode, fosite.RefreshToken, c.Config.GetRefreshTokenLifespan(ctx))
	if rtLifespan > -1 {
		request.GetSession().SetExpiresAt(fosite.RefreshToken, time.Now().UTC().Add(rtLifespan).Round(time.Second))
	}

	return nil
}

func canIssueRefreshToken(ctx context.Context, c *AuthorizeExplicitGrantHandler, request fosite.Requester) bool {
	scope := c.Config.GetRefreshTokenScopes(ctx)
	// Require one of the refresh token scopes, if set.
	if len(scope) > 0 && !request.GetGrantedScopes().HasOneOf(scope...) {
		return false
	}
	// Do not issue a refresh token to clients that cannot use the refresh token grant type.
	if !request.GetClient().GetGrantTypes().Has("refresh_token") {
		return false
	}
	return true
}

func (c *AuthorizeExplicitGrantHandler) revokeAuthorizeCodeTokens(ctx context.Context, reqID string) error {
	hint := "The authorization code has already been used."
	debug := ""

	if revErr := c.TokenRevocationStorage.RevokeAccessToken(ctx, reqID); revErr != nil {
		hint += " Additionally, an error occurred during processing the access token revocation."
		debug += "Revocation of access_token lead to error " + revErr.Error() + "."
	}

	if revErr := c.TokenRevocationStorage.RevokeRefreshToken(ctx, reqID); revErr != nil {
		hint += " Additionally, an error occurred during processing the refresh token revocation."
		debug += "Revocation of refresh_token lead to error " + revErr.Error() + "."
	}

	return errorsx.WithStack(fosite.ErrInvalidGrant.WithHint(hint).WithDebug(debug))
}

func (c *AuthorizeExplicitGrantHandler) PopulateTokenEndpointResponse(ctx context.Context, requester fosite.AccessRequester, responder fosite.AccessResponder) (err error) {
	if !c.CanHandleTokenEndpointRequest(ctx, requester) {
		return errorsx.WithStack(fosite.ErrUnknownRequest)
	}

	code := requester.GetRequestForm().Get("code")
	signature := c.AuthorizeCodeStrategy.AuthorizeCodeSignature(ctx, code)

	// Keep the non-transactional context so post-rollback revocation executes outside the failed transaction.
	outerCtx := ctx

	txCtx, beginErr := storage.MaybeBeginTx(outerCtx, c.CoreStorage)
	if beginErr != nil {
		return errorsx.WithStack(fosite.ErrServerError.WithWrap(beginErr).WithDebug(beginErr.Error()))
	}

	txActive := true
	rollbackTx := func() error {
		if !txActive {
			return nil
		}

		txActive = false

		return storage.MaybeRollbackTx(txCtx, c.CoreStorage)
	}
	defer func() {
		if err != nil {
			if rollBackTxnErr := rollbackTx(); rollBackTxnErr != nil {
				err = errorsx.WithStack(fosite.ErrServerError.WithWrap(err).WithDebugf("error: %s; rollback error: %s", err, rollBackTxnErr))
			}
		}
	}()

	handleReuse := func(cause error, reqID string) error {
		if rollBackTxnErr := rollbackTx(); rollBackTxnErr != nil {
			return errorsx.WithStack(fosite.ErrServerError.WithWrap(cause).WithDebugf("error: %s; rollback error: %s", cause, rollBackTxnErr))
		}

		return c.revokeAuthorizeCodeTokens(outerCtx, reqID)
	}

	authorizeRequest, getErr := c.CoreStorage.GetAuthorizeCodeSession(txCtx, signature, requester.GetSession())
	if errors.Is(getErr, fosite.ErrInvalidatedAuthorizeCode) {
		if authorizeRequest == nil {
			return fosite.ErrServerError.
				WithHint("Misconfigured code lead to an error that prohibited the OAuth 2.0 Framework from processing this request.").
				WithDebug("GetAuthorizeCodeSession must return a value for \"fosite.Requester\" when returning \"ErrInvalidatedAuthorizeCode\".")
		}

		return handleReuse(getErr, authorizeRequest.GetID())
	} else if getErr != nil {
		return errorsx.WithStack(fosite.ErrServerError.WithWrap(getErr).WithDebug(getErr.Error()))
	} else if validateErr := c.AuthorizeCodeStrategy.ValidateAuthorizeCode(txCtx, requester, code); validateErr != nil {
		// This needs to happen after store retrieval for the session to be hydrated properly
		return errorsx.WithStack(fosite.ErrInvalidRequest.WithWrap(validateErr).WithDebug(validateErr.Error()))
	}

	for _, scope := range authorizeRequest.GetGrantedScopes() {
		requester.GrantScope(scope)
	}

	for _, audience := range authorizeRequest.GetGrantedAudience() {
		requester.GrantAudience(audience)
	}

	access, accessSignature, accessErr := c.AccessTokenStrategy.GenerateAccessToken(txCtx, requester)
	if accessErr != nil {
		return errorsx.WithStack(fosite.ErrServerError.WithWrap(accessErr).WithDebug(accessErr.Error()))
	}

	var refresh, refreshSignature string
	if canIssueRefreshToken(txCtx, c, authorizeRequest) {
		var refreshErr error
		refresh, refreshSignature, refreshErr = c.RefreshTokenStrategy.GenerateRefreshToken(txCtx, requester)
		if refreshErr != nil {
			return errorsx.WithStack(fosite.ErrServerError.WithWrap(refreshErr).WithDebug(refreshErr.Error()))
		}
	}

	if invErr := c.CoreStorage.InvalidateAuthorizeCodeSession(txCtx, signature); errors.Is(invErr, fosite.ErrInvalidatedAuthorizeCode) {
		return handleReuse(invErr, authorizeRequest.GetID())
	} else if errors.Is(invErr, fosite.ErrSerializationFailure) {
		return errorsx.WithStack(fosite.ErrInvalidGrant.WithWrap(invErr).WithDebug(invErr.Error()).
			WithHint("The authorization code could not be exchanged because of concurrent requests."))
	} else if invErr != nil {
		return errorsx.WithStack(fosite.ErrServerError.WithWrap(invErr).WithDebug(invErr.Error()))
	}

	if createAccessErr := c.CoreStorage.CreateAccessTokenSession(txCtx, accessSignature, requester.Sanitize([]string{})); createAccessErr != nil {
		return errorsx.WithStack(fosite.ErrServerError.WithWrap(createAccessErr).WithDebug(createAccessErr.Error()))
	}

	if refreshSignature != "" {
		if createRefreshErr := c.CoreStorage.CreateRefreshTokenSession(txCtx, refreshSignature, accessSignature, requester.Sanitize([]string{})); createRefreshErr != nil {
			return errorsx.WithStack(fosite.ErrServerError.WithWrap(createRefreshErr).WithDebug(createRefreshErr.Error()))
		}
	}

	if commitErr := storage.MaybeCommitTx(txCtx, c.CoreStorage); errors.Is(commitErr, fosite.ErrInvalidatedAuthorizeCode) {
		return handleReuse(commitErr, authorizeRequest.GetID())
	} else if errors.Is(commitErr, fosite.ErrSerializationFailure) {
		return errorsx.WithStack(fosite.ErrInvalidGrant.WithWrap(commitErr).WithDebug(commitErr.Error()).
			WithHint("The authorization code could not be exchanged because of concurrent requests."))
	} else if commitErr != nil {
		return errorsx.WithStack(fosite.ErrServerError.WithWrap(commitErr).WithDebug(commitErr.Error()))
	}

	txActive = false

	responder.SetAccessToken(access)
	responder.SetTokenType("bearer")
	atLifespan := fosite.GetEffectiveLifespan(requester.GetClient(), fosite.GrantTypeAuthorizationCode, fosite.AccessToken, c.Config.GetAccessTokenLifespan(outerCtx))
	responder.SetExpiresIn(getExpiresIn(requester, fosite.AccessToken, atLifespan, time.Now().UTC()))
	responder.SetScopes(requester.GetGrantedScopes())
	if refresh != "" {
		responder.SetExtra("refresh_token", refresh)
	}

	return nil
}

func (c *AuthorizeExplicitGrantHandler) CanSkipClientAuth(ctx context.Context, requester fosite.AccessRequester) bool {
	return false
}

func (c *AuthorizeExplicitGrantHandler) CanHandleTokenEndpointRequest(ctx context.Context, requester fosite.AccessRequester) bool {
	// grant_type REQUIRED.
	// Value MUST be set to "authorization_code"
	return requester.GetGrantTypes().ExactOne("authorization_code")
}

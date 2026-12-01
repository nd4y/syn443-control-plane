package enrollment

import (
	"context"
	"io"
	"net/http"
	"strconv"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
)

type archiveDownloadEndpoint interface {
	Download(context.Context, string, string, []byte, func(context.Context, []byte, SupportArchiveDownloadBounds) error) error
}

// InstallSupportArchiveDownload opts in before serving. The download verifier
// is the dedicated Control OIDC client, independent of device enrollment.
// Archive trust and custody come from the already installed archive service.
func (a *API) InstallSupportArchiveDownload(ctx context.Context, controlVerifier Verifier, acr string) error {
	if a == nil || a.supportArchive == nil || a.archiveDownload != nil || controlVerifier == nil {
		return ErrDenied
	}
	archive := a.supportArchive
	backend, ok := archive.backend.(*supportArchiveSQLDevice)
	if !ok {
		return ErrDenied
	}
	downloader, err := NewSupportArchiveDownloader(ctx, a.Store, controlVerifier, a.Origin, acr,
		backend.head, archive.configRoots, archive.policyRoots, archive.codec, a.Clock)
	if err != nil {
		return err
	}
	a.archiveDownload = downloader
	return nil
}

func (a *API) serveSupportArchiveDownload(w http.ResponseWriter, r *http.Request) {
	if len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Range")) != 0 ||
		len(r.Header.Values("Content-Encoding")) != 0 || len(r.TransferEncoding) != 0 || len(r.Header.Values("Content-Type")) != 1 ||
		r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "invalid_archive_download", http.StatusBadRequest)
		return
	}
	token, err := requestToken(r)
	if err != nil {
		failure(w, identity.ErrInvalid)
		return
	}
	if !a.requests.acquire(w, r, a.Clock(), "1") {
		return
	}
	defer func() { <-a.requests.slots }()

	const maxRequestBytes = supportarchive.MaxDocumentBytes
	if r.ContentLength > maxRequestBytes {
		http.Error(w, "invalid_archive_download", http.StatusRequestEntityTooLarge)
		return
	}
	input, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes+1))
	defer clear(input)
	if len(input) > maxRequestBytes {
		http.Error(w, "invalid_archive_download", http.StatusRequestEntityTooLarge)
		return
	}
	if err != nil || len(input) < 2 || int64(len(input)) != r.ContentLength {
		http.Error(w, "invalid_archive_download", http.StatusBadRequest)
		return
	}

	wrote := false
	err = a.archiveDownload.Download(r.Context(), token, r.Header.Get("DPoP"), input,
		func(ctx context.Context, plain []byte, bounds SupportArchiveDownloadBounds) error {
			deadline, ok := ctx.Deadline()
			if wrote || !ok || ctx.Err() != nil || bounds.Bytes != len(plain) ||
				len(plain) < 22 || len(plain) > supportarchive.MaxArchiveBytes {
				return ErrUnavailable
			}
			control := http.NewResponseController(w)
			if control.SetWriteDeadline(deadline) != nil || ctx.Err() != nil {
				return ErrUnavailable
			}
			w.Header().Set("Content-Type", supportarchive.DownloadMediaType)
			w.Header().Set("Content-Disposition", supportarchive.DownloadDisposition)
			w.Header().Set("Content-Length", strconv.Itoa(len(plain)))
			wrote = true
			n, err := w.Write(plain)
			if err != nil {
				return err
			}
			if n != len(plain) {
				return io.ErrShortWrite
			}
			return control.Flush()
		})
	if wrote {
		return
	}
	if err == nil {
		err = ErrUnavailable
	}
	failure(w, err)
}

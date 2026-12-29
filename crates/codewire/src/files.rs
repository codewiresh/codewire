//! File transfer calls on [`CodewireClient`] through the generated
//! `FileService` client.

use crate::*;

impl CodewireClient {
    pub async fn list_files(
        &self,
        request: ListFilesRequest,
    ) -> Result<ListFilesResponse, ClientError> {
        self.inner
            .files
            .list_files_with_options(request, self.session_unary_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// The entry `list_files` shows for one path, without listing its
    /// folder; a final symlink is described as itself. A missing path is
    /// `NotFound`.
    pub async fn stat_file(
        &self,
        request: StatFileRequest,
    ) -> Result<StatFileResponse, ClientError> {
        self.inner
            .files
            .stat_file_with_options(request, self.session_unary_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// Writes 1 to 1,000 files, up to 16 MiB in all, in one call; no file is
    /// put in place until every file is staged. A request that breaks a rule
    /// is refused whole as `InvalidArgument`.
    pub async fn write_files(
        &self,
        request: WriteFilesRequest,
    ) -> Result<WriteFilesResponse, ClientError> {
        self.inner
            .files
            .write_files_with_options(request, self.session_unary_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// Creates a directory at `request.path`.
    pub async fn mkdir(&self, request: MkdirRequest) -> Result<MkdirResponse, ClientError> {
        self.inner
            .files
            .mkdir_with_options(request, self.session_unary_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// Removes a file, symlink, or directory at `request.path`.
    pub async fn remove(&self, request: RemoveRequest) -> Result<RemoveResponse, ClientError> {
        self.inner
            .files
            .remove_with_options(request, self.session_unary_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// The file's frames as they arrive, so a caller can write a large file
    /// without holding it (#3968).
    pub async fn download_file(
        &self,
        request: DownloadFileRequest,
    ) -> Result<
        impl futures_util::Stream<Item = Result<DownloadFileResponse, ClientError>> + Send + use<>,
        ClientError,
    > {
        let stream = self
            .inner
            .files
            .download_file_with_options(request, self.auth_options().await?)
            .await
            .map_err(ClientError::from)?;
        Ok(futures_util::stream::try_unfold(
            stream,
            |mut stream| async move {
                let message = stream
                    .message::<DownloadFileResponse>()
                    .await
                    .map_err(ClientError::from)?
                    .map(|message| message.to_owned_message());
                Ok(message.map(|message| (message, stream)))
            },
        ))
    }

    /// Sends the requests as the stream yields them; a stream that stops
    /// without ending holds the call open until the caller drops it, which
    /// aborts the upload (#3968).
    pub async fn upload_file(
        &self,
        requests: impl futures_util::Stream<Item = UploadFileRequest> + Send + 'static,
    ) -> Result<UploadFileResponse, ClientError> {
        self.inner
            .files
            .upload_file_with_options(requests, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// One part of a resumable upload (#4373), sent as the stream yields it.
    pub async fn upload_file_part(
        &self,
        requests: impl futures_util::Stream<Item = UploadFilePartRequest> + Send + 'static,
    ) -> Result<UploadFilePartResponse, ClientError> {
        self.inner
            .files
            .upload_file_part_with_options(requests, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// Copies a regular file directly between two sandboxes in the same
    /// organization without transiting the caller, yielding live progress and
    /// dual-end SHA-256 verification frames.
    pub async fn copy_file(
        &self,
        request: CopyFileRequest,
    ) -> Result<
        impl futures_util::Stream<Item = Result<CopyFileResponse, ClientError>> + Send + use<>,
        ClientError,
    > {
        let stream = self
            .inner
            .files
            .copy_file_with_options(request, self.auth_options().await?)
            .await
            .map_err(ClientError::from)?;
        Ok(futures_util::stream::try_unfold(
            stream,
            |mut stream| async move {
                let message = stream
                    .message::<CopyFileResponse>()
                    .await
                    .map_err(ClientError::from)?
                    .map(|message| message.to_owned_message());
                Ok(message.map(|message| (message, stream)))
            },
        ))
    }
}

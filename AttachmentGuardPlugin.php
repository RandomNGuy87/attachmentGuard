<?php

/**
 * @file AttachmentGuardPlugin.php
 *
 * Distributed under the GNU GPL v3.
 *
 * @class AttachmentGuardPlugin
 *
 * @brief Recusa, no envio, anexos com código executável (OJS 3.5): programas,
 *  Office com macros, PDF com JavaScript. Vale para autores, avaliadores e
 *  editores. Não é antivírus. Se o filtro falhar, o arquivo é aceito e a falha
 *  vai para o log: ele nunca pode impedir o recebimento de um artigo.
 */

namespace APP\plugins\generic\attachmentGuard;

use APP\core\Application;
use PKP\plugins\GenericPlugin;
use PKP\plugins\Hook;

class AttachmentGuardPlugin extends GenericPlugin
{
    public function register($category, $path, $mainContextId = null)
    {
        $success = parent::register($category, $path, $mainContextId);
        if (Application::isUnderMaintenance()) {
            return $success;
        }
        if ($success && $this->getEnabled($mainContextId)) {
            // Submissão, versão revisada e composição (API)
            Hook::add('SubmissionFile::validate', $this->checkApiUpload(...));
            // Anexo de parecer, de discussão e demais envios pela janela "Enviar arquivo"
            Hook::add('submissionfilesuploadform::validate', $this->checkFormUpload(...));
        }
        return $success;
    }

    public function getDisplayName()
    {
        return __('plugins.generic.attachmentGuard.displayName');
    }

    public function getDescription()
    {
        return __('plugins.generic.attachmentGuard.description');
    }

    public function checkApiUpload(string $hookName, array $args): bool
    {
        $message = $this->refusal('file');
        if ($message !== null) {
            $args[0]['file'] = [$message];
        }
        return Hook::CONTINUE;
    }

    public function checkFormUpload(string $hookName, array $args): bool
    {
        $message = $this->refusal('uploadedFile');
        if ($message !== null) {
            $args[0]->addError('uploadedFile', $message);
        }
        return Hook::CONTINUE;
    }

    /** Mensagem de recusa do arquivo enviado neste pedido; null se pode entrar. */
    private function refusal(string $field): ?string
    {
        try {
            $path = $_FILES[$field]['tmp_name'] ?? null;
            $name = $_FILES[$field]['name'] ?? null;
            if (!is_string($path) || !is_string($name) || !is_file($path)) {
                return null;
            }
            $reason = FileInspector::inspect($path, $name);
            if ($reason === null) {
                return null;
            }
            // Sem nome de arquivo nem de pessoa no log: só o motivo.
            error_log('attachmentGuard: arquivo recusado, motivo ' . $reason);
            return __('plugins.generic.attachmentGuard.refused.' . $reason);
        } catch (\Throwable $e) {
            error_log('attachmentGuard: arquivo aceito sem inspeção: ' . $e->getMessage());
            return null;
        }
    }
}

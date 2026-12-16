import { api } from './client'

/** GET/PUT /projects/{id}/notification-recipients */
export interface NotificationRecipientsView {
  project_id: number
  recipients: string[]
  /** false when vuln_scan.notifications is off in the gate config: the list is kept but nothing is sent. */
  delivery_enabled: boolean
}

export const notificationsApi = {
  getRecipients: (projectId: number) =>
    api
      .get<NotificationRecipientsView>(`/projects/${projectId}/notification-recipients`)
      .then((r) => r.data),

  /** Replaces the whole list; an empty list turns notifications off for the project. */
  putRecipients: (projectId: number, recipients: string[]) =>
    api
      .put<NotificationRecipientsView>(`/projects/${projectId}/notification-recipients`, { recipients })
      .then((r) => r.data),
}

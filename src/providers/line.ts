import { HTTPException } from 'hono/http-exception'
import { z } from 'zod'
import { parseJson, verifyHmac, type ProviderDelivery } from '../provider.ts'
import type { WorkerEnv } from '../webhook.ts'

const eventSchema = z.object({
  webhookEventId: z.string().regex(/^[!-~]{1,128}$/),
  type: z.string().regex(/^[a-zA-Z][a-zA-Z0-9_]{0,63}$/),
  timestamp: z.number().optional(),
  source: z
    .object({
      type: z.string(),
      userId: z.string().optional(),
      groupId: z.string().optional(),
      roomId: z.string().optional(),
    })
    .optional(),
  message: z
    .object({ id: z.string(), type: z.string(), text: z.string().optional() })
    .optional(),
  postback: z.object({ data: z.string() }).optional(),
  unsend: z.object({ messageId: z.string().min(1).max(128) }).optional(),
})

export async function line(
  request: Request,
  env: WorkerEnv['Bindings'],
): Promise<ProviderDelivery> {
  const secret = env.LINE_CHANNEL_SECRET
  if (!secret) throw new HTTPException(503, { message: 'Configure LINE_CHANNEL_SECRET first' })
  const signature = request.headers.get('X-Line-Signature') ?? ''
  if (!/^[A-Za-z0-9+/]{43}=$/.test(signature)) {
    throw new HTTPException(401, { message: 'Invalid LINE signature' })
  }
  const body = await request.arrayBuffer()
  const digest = Uint8Array.from(atob(signature), (char) => char.charCodeAt(0))
  if (!(await verifyHmac('SHA-256', secret, body, digest))) {
    throw new HTTPException(401, { message: 'Invalid LINE signature' })
  }

  // A signed batch must never fail as a whole: one unexpected event (for
  // example an image or another non-text message with a shape we do not
  // model) would otherwise make LINE retry the batch and block later
  // deliveries. Skip events that do not parse and acknowledge the rest.
  const parsed = parseJson(body)
  const rawEvents =
    parsed && typeof parsed === 'object' && Array.isArray((parsed as { events?: unknown }).events)
      ? (parsed as { events: unknown[] }).events
      : []
  const events = rawEvents.flatMap((raw) => {
    const result = eventSchema.safeParse(raw)
    return result.success ? [result.data] : []
  })
  return {
    retractedMessageIds: events.flatMap((event) =>
      event.type === 'unsend' && event.unsend ? [event.unsend.messageId] : [],
    ),
    events: events.map(({ webhookEventId, ...event }) => {
      // Content-bearing messages (image/video/audio/file) carry their
      // message ID in the placeholder so the receiver can fetch the data
      // from LINE's content API. Other non-text types stay plain.
      const contentTypes = new Set(['image', 'video', 'audio', 'file'])
      const placeholder =
        event.message && contentTypes.has(event.message.type) && /^[!-~]{1,128}$/.test(event.message.id)
          ? `[${event.message.type}:${event.message.id}]`
          : `[${event.message?.type ?? 'message'}]`
      const body =
        event.type === 'message' ? (event.message?.text ?? placeholder) : event.type
      const origin =
        event.source?.type === 'group' && event.source.groupId
          ? `group:${event.source.groupId}`
          : event.source?.type === 'room' && event.source.roomId
            ? `room:${event.source.roomId}`
            : null
      return {
        key: webhookEventId,
        messageId: event.type === 'message' ? event.message?.id : undefined,
        type: event.type.toLowerCase(),
        text: origin ? `${origin}\n${body}` : body,
      }
    }),
    response: new Response(null),
  }
}

// Fixture: a LangGraph agent whose model is set when the app starts. Never run.
import { StateGraph } from '@langchain/langgraph'
import { ChatOpenAI } from '@langchain/openai'

const model = new ChatOpenAI({ model: process.env.SUPPORT_MODEL })

export const graph = new StateGraph({ channels: {} }).compile()
export { model }

import fetch from "node-fetch";
import { errorLog } from "./helper";
import INAccount from "./interfaces/account.interface";
import IBoard from "./interfaces/board.interface";
import Color from "./models/color";
import Space from "./models/spacing";
import Typography from "./models/typography";

export async function getAccount(token: string): Promise<INAccount> {
	const url = `https://api.figma.com/v1/me`;
	try {
		const result = await fetch(url, {
			headers: { "X-FIGMA-TOKEN": token },
			method: "get"
		});
		return result.json();
	} catch (err) {
		console.error(err);
	}
}

export async function getBoard(token: string, board: string): Promise<IBoard> {
	const url = `https://api.figma.com/v1/files/${board}`;
	try {
		const result = await fetch(url, {
			headers: { "X-FIGMA-TOKEN": token },
			method: "get"
		});
		return result.json();
	} catch (err) {
		console.log(err);
	}
}

export async function auth(token: string, board: string): Promise<any> {
	const url = `https://api.figma.com/v1/files/${board}`;
	let response;
	try {
		response = await fetch(url, {
			headers: { "X-FIGMA-TOKEN": token },
			method: "get"
		});
		if (response.status === 200) {
			return await response.json();
		} else {
			switch (response.status) {
				case 403:
					throw new Error(`${response.status} - Figgo cannot authenicate you`);
				case 404:
					throw new Error(
						`${response.status} - Figgo cannot find board (id:${board})`
					);
				default:
					break;

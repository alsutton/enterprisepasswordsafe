/*
 * Copyright (c) 2001-2027 Al Sutton
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

package com.enterprisepasswordsafe.engine.scripting;

import java.io.*;
import java.util.Map;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Object which implements a "waitfor" and "send" commands in a stream.
 * 
 * @author Compaq_Owner
 */

public class SimpleTerminalInteractor {

	/**
	 * The timeout for a wait script.
	 */
	
	private static final long WAIT_TIMEOUT = 60 * 1000;	// 60s
	
	/**
	 * The stdin stream from the endpoint.
	 */
	
	private final InputStream stdout;
	
	/**
	 * The stderr stream from the endpoint.
	 */
	
	private final InputStream stderr;
	
	/**
	 * The output stream to the endpoint.
	 */
	
	private final OutputStream stdin;
	
	/**
	 * Constructor. Store the reader and writer.
	 */
	
	public SimpleTerminalInteractor( InputStream theStdout, 
			InputStream theStderr, OutputStream theStdin ) {
		stdout = theStdout;
		stderr = theStderr;
		stdin = theStdin;		
	}
	
	/**
	 * Constructor. Store the reader and writer.
	 */
	
	public SimpleTerminalInteractor( InputStream theStdout, OutputStream theStdin ) {
		stdout = theStdout;
		stderr = theStdout;
		stdin = theStdin;		
	}
	
	/**
	 * Decode the escape characters in a line. Unknown escapes and a trailing
	 * backslash are preserved.
	 */
	
	public static String removeEscapeCharacters( String original ) {
		StringBuilder newString = new StringBuilder(original.length());
		for( int i = 0 ; i < original.length() ; i++) {
			char thisChar = original.charAt(i);
			if(thisChar == '\\') {
				if( i + 1 == original.length() ) {
					newString.append(thisChar);
					continue;
				}
				thisChar = original.charAt(++i);
				switch( thisChar ) {
					case 'n':
						newString.append('\n');
						break;
					case 'r':
						newString.append('\r');
						break;
					case 't':
						newString.append('\t');
						break;
					case '\\':
						newString.append('\\');
						break;
					default:
						newString.append('\\').append(thisChar);
						break;
				}
			} else {
				newString.append(thisChar);
			}
		}
		return newString.toString();
	}
	
	/**
	 * Run a specific script.
	 * 
	 * @param script The script to run.
	 */
	
	public void runScript( Map<String,String> parameters, String script ) 
		throws IOException {

		try (LineNumberReader lnr = new LineNumberReader(new StringReader(script))) {
			String nextLine;
			while ((nextLine = lnr.readLine()) != null) {
				try {
					// Ignore blank lines and comments.
					if (nextLine.isBlank()
							|| nextLine.startsWith("#")) {
						continue;
					}

					int commandSpaceIdx = nextLine.indexOf(' ');
					if (commandSpaceIdx == -1) {
						throw new IOException("Command not found.");
					}

					String command = nextLine.substring(0, commandSpaceIdx);
					if (command.equalsIgnoreCase("send")) {
						String outputLine = removeEscapeCharacters(
								nextLine.substring(commandSpaceIdx + 1)
						);
						outputLine = substituteParameters(parameters, outputLine);
						byte[] data = outputLine.getBytes();
						stdin.write(data);
						stdin.flush();
					} else if (command.equalsIgnoreCase("waitfor")) {
						String waitForText =
								substituteParameters(
										parameters,
										nextLine.substring(commandSpaceIdx + 1)
								);
						waitForString(waitForText);
					} else {
						throw new IOException("Command not recognised: " + command);
					}
				} catch (IOException ioe) {
					Logger.
							getLogger(getClass().toString()).
							log(Level.WARNING,
									"Error procesung script at line " + lnr.getLineNumber() + ":\"" + nextLine + "\"",
									ioe);
					throw ioe;
				}
			}
		}
	}
	
	/**
	 * Substitute the parameters in a script for the actual values in a single
	 * pass. Substituted values are inserted literally and are not scanned for
	 * further placeholders.
	 * 
	 * @param values The values to substitute.
	 * @param text The text to substitute the varibles in.
	 * 
	 * @return The text with the variables substituted.
	 */
	public static String substituteParameters( final Map<String,String> values, 
			final String text ) {
		
		StringBuilder newText = new StringBuilder(text.length());
		int previousEnd = 0;
		int startIdx = text.indexOf("${");
		while( startIdx != -1 ) {
			int endIdx = text.indexOf("}", startIdx + 2);
			if( endIdx == -1 ) {
				break;
			}
			
			newText.append(text, previousEnd, startIdx);
			String variableName = text.substring(startIdx+2, endIdx);
			String value = values.get(variableName); 
			if( value != null ) {
				newText.append(value);
			}
			previousEnd = endIdx + 1;
			startIdx = text.indexOf("${", previousEnd);
		}
		newText.append(text, previousEnd, text.length());
		
		return newText.toString();
	}
	
	/**
	 * Method to wait for a particular string to arrive on the input stream. 
	 */
	
	public void waitForString( String theString ) 
		throws IOException {		
		InputWaiter waiter;
		if			( theString.startsWith("stdout") ) {
			waiter = new InputWaiter(stdout, theString.substring(7, theString.length()), WAIT_TIMEOUT);
		} else if	(theString.startsWith("stderr") ) {
			waiter = new InputWaiter(stderr, theString.substring(7, theString.length()), WAIT_TIMEOUT);
		} else {
			throw new IOException ("Unknown stream");
		}		
		
		waiter.start();
		try {
			waiter.join(WAIT_TIMEOUT);
		}
		catch( InterruptedException ie ) {
			// Do nothing, the thread could be interrupted at the end of
			// the run method.
		}
		
		if(waiter.textFound()) {
			return;
		}
		
		IOException theException = waiter.getException();
		if(theException == null ) {
			theException = new IOException("The string \"" + theString.substring(7)+
					"\" was not found on "+ theString.substring(0,6));
		}
		throw theException;
	}
}

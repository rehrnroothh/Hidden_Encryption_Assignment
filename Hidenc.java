import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Random;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.spec.SecretKeySpec;

public class Hidenc {
    public static void main(String[] args) throws Exception{
        if (args.length<4) {
            System.err.println("Not enough arguments, please give at least four arguments for key, inputfile, outputfile,and size order does not matter");
            System.exit(1);
            return;
        }
        String keyString=null;
        String decrytionInputData=null;
        String encryptedOutputData=null;
        int offset=-1;
        int size=2048;

        for (String argument:args){
            if(argument.contains("=")){
            String[] splittedArg=argument.split("=",2);
            String argType= splittedArg[0];
            String argContent=splittedArg[1];

            if(argType.equals("--key")){
                keyString=argContent;
            }
            else if(argType.equals("--input")){
                decrytionInputData=argContent;
            }else if(argType.equals("--output")){
                encryptedOutputData=argContent;
            }else if(argType.equals("--offset")){
                offset=Integer.parseInt(argContent);
            }
            else{
                System.err.println("Unknown argument, make sure to specify content with: --key=KEY, --input=inputfile, or --output=outputfile");
            }
        }
        for(int i=0; i<args.length;i++){
        if(args[i].equals("--size")){
                size= Integer.parseInt(args[i+1]);
            }
        }
        }
        if (keyString==null||encryptedOutputData==null||decrytionInputData==null) {
            System.err.println("One or more parameters missing");
            System.exit(1);
        }
        if (offset==-1) {
            offset= new Random().nextInt(size-128);
        }

        //key to bytes
        byte [] key= keyStringToBytes(keyString);

        File inputFile= new File(decrytionInputData);
        byte[] hideData= new byte[(int)inputFile.length()];
        try(FileInputStream readInputStream= new FileInputStream(inputFile)){
            readInputStream.read(hideData);
        }catch (Exception e) {
            System.err.println("could not read inputfile");
            System.exit(1);
        }

        //computation of hash
        MessageDigest md5= MessageDigest.getInstance("MD5");
        byte[] hashOfKey= md5.digest(key);
        byte[] hashOfData=md5.digest(hideData);

        int blobSize=hashOfKey.length+hideData.length+hashOfKey.length+hashOfData.length;
        byte[] blob=new byte[blobSize];
        int blobPos=0;
        for(int i=0;i<hashOfKey.length;i++){
            blob[blobPos++]=hashOfKey[i];
        }
        for(int i=0;i<hideData.length;i++){
            blob[blobPos++]=hideData[i];
        }
        for(int i=0;i<hashOfKey.length;i++){
            blob[blobPos++]=hashOfKey[i];
        }
        for(int i=0;i<hashOfData.length;i++){
            blob[blobPos++]=hashOfData[i];
        }

        byte [] encryptedBlob= encryptBlob(blob,key);

        byte[] container=new byte[size];
        new Random().nextBytes(container);

        if (encryptedBlob.length+offset>container.length) {
            System.err.println("blob does not fit container with the given offset, make offset smaller.");
            System.exit(1);
        }
        for(int i=0;i<encryptedBlob.length;i++){
            container[offset+i]=encryptedBlob[i];
        }

        try 
            (FileOutputStream output= new FileOutputStream(encryptedOutputData)){
                output.write(container);
                System.out.println("Successful operation, encrypted message written to "+encryptedOutputData);
        } catch (Exception e) {
           System.err.println("failed to write hidden info to output");
        }

    }
    private static byte[] keyStringToBytes(String keyString){
            byte[] keyByets= new byte[keyString.length()/2];

            int index=0;
            for(int i=0; i<keyString.length();i+=2){
                String bytePair=keyString.substring(i, i+2);
                keyByets[index]= (byte)Integer.parseInt(bytePair,16);
                index++;
            }
            return keyByets;
        }

    private static byte[] encryptBlob(byte[] decryptedBlob, byte[] key) throws NoSuchAlgorithmException, NoSuchPaddingException, InvalidKeyException, IllegalBlockSizeException, BadPaddingException{
        SecretKeySpec AESkey= new SecretKeySpec(key, "AES");
        Cipher encryptionCipher= Cipher.getInstance("AES/ECB/NoPadding");
        encryptionCipher.init(Cipher.ENCRYPT_MODE, AESkey);
        byte[] encryptedBlob=encryptionCipher.doFinal(decryptedBlob);
        return encryptedBlob;
    }
}
